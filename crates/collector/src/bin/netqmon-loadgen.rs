use std::error::Error;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netqmon_protocol::v1::{
    AgentHealth, CounterSanityStatus, DeviceObservation, Direction, DnsObservation, DnsRecordType,
    EnrollRequest, EnrollResponse, FlowDelta, FlowLifecycle, OffloadStatus, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, encode_telemetry_batch};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Replay,
    Basic,
    Pipeline,
    Ipv6,
    Dns,
    All,
}

impl Scenario {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "basic" => Ok(Self::Basic),
            "pipeline" => Ok(Self::Pipeline),
            "ipv6" => Ok(Self::Ipv6),
            "dns" => Ok(Self::Dns),
            "all" => Ok(Self::All),
            "replay" => Ok(Self::Replay),
            _ => Err(format!(
                "unknown scenario '{value}', expected basic, pipeline, ipv6, dns, or all"
            )),
        }
    }

    fn includes_pipeline(self) -> bool {
        matches!(self, Self::Basic | Self::Pipeline | Self::All)
    }

    fn includes_ipv6(self) -> bool {
        matches!(self, Self::Ipv6 | Self::All)
    }

    fn includes_dns(self) -> bool {
        matches!(self, Self::Dns | Self::All)
    }
}

struct Config {
    address: String,
    enrollment_token: String,
    batches: u64,
    scenario: Scenario,
    boot_id: String,
    gateway_name: String,
    start_ms: u64,
    input: Option<PathBuf>,
    rate: Option<f64>,
    flow_batch: usize,
    concurrency: usize,
    saturate: bool,
    out: Option<PathBuf>,
    dry_run: bool,
    verify_replay: bool,
    identified_devices: bool,
    credential_in: Option<PathBuf>,
    credential_out: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Credentials {
    gateway_id: String,
    agent_token: String,
    boot_id: String,
    address: String,
}

impl Credentials {
    fn from_enrollment(config: &Config, enrollment: &EnrollResponse) -> Self {
        Self {
            gateway_id: enrollment.gateway_id.clone(),
            agent_token: enrollment.agent_token.clone(),
            boot_id: config.boot_id.clone(),
            address: config.address.clone(),
        }
    }

    fn from_json(text: &str) -> Result<Self, Box<dyn Error>> {
        let credentials: Self = serde_json::from_str(text)?;
        if credentials.gateway_id.is_empty() || credentials.agent_token.is_empty() {
            return Err("credential JSON is missing gateway_id or agent_token".into());
        }
        if credentials.boot_id.is_empty() {
            return Err("credential JSON is missing boot_id".into());
        }
        Ok(credentials)
    }

    fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    fn into_enrollment(self) -> EnrollResponse {
        EnrollResponse {
            gateway_id: self.gateway_id,
            agent_token: self.agent_token,
            protocol_version: PROTOCOL_VERSION,
        }
    }
}

fn read_credentials(path: &Path) -> Result<Credentials, Box<dyn Error>> {
    Credentials::from_json(&fs::read_to_string(path)?)
}

fn write_credentials(
    path: &Path,
    config: &Config,
    enrollment: &EnrollResponse,
) -> Result<(), Box<dyn Error>> {
    fs::write(
        path,
        Credentials::from_enrollment(config, enrollment).to_json()?,
    )?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::parse(std::env::args().skip(1))?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config))
}

async fn run(config: Config) -> Result<(), Box<dyn Error>> {
    if config.scenario == Scenario::Replay {
        return replay(config).await;
    }
    let mut config = config;
    let enrollment = enroll_with_credentials(&mut config).await?;
    for sequence in 1..=config.batches {
        let batch = batch(&config, &enrollment.gateway_id, sequence);
        let encoded = encode_telemetry_batch(&batch, 1)?;
        let headers = telemetry_headers(&enrollment.agent_token, encoded.encoding.http_value());
        let (status, _) = post(
            &config.address,
            "/v1/ingest/telemetry",
            &headers,
            &encoded.body,
        )
        .await?;
        if status != 204 && status != 200 {
            return Err(format!("batch {sequence} returned HTTP {status}").into());
        }
        if config.verify_replay {
            let (status, _) = post(
                &config.address,
                "/v1/ingest/telemetry",
                &headers,
                &encoded.body,
            )
            .await?;
            if status != 200 {
                return Err(format!("duplicate batch {sequence} returned HTTP {status}").into());
            }
        }
        if config.scenario.includes_pipeline() {
            let samples = bittorrent_sample(&batch);
            let encoded = netqmon_protocol::encode_flow_sample_batch(&samples, usize::MAX)?;
            let (status, _) = post(
                &config.address,
                "/v1/ingest/samples",
                &[
                    ("Content-Type", "application/x-protobuf".into()),
                    (
                        "Authorization",
                        format!("Bearer {}", enrollment.agent_token),
                    ),
                ],
                &encoded.body,
            )
            .await?;
            if status != 204 {
                return Err(format!("sample batch {sequence} returned HTTP {status}").into());
            }
        }
        if sequence < config.batches {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    println!(
        "netqmon-loadgen sent {} {:?} telemetry batches",
        config.batches, config.scenario
    );
    Ok(())
}

fn bittorrent_sample(batch: &TelemetryBatch) -> netqmon_protocol::v1::FlowSampleBatch {
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};
    let flow = batch
        .flows
        .iter()
        .find(|flow| flow.remote_port == 51_413)
        .unwrap();
    let mut packet = vec![0u8; 108];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&108u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&flow.client_ip);
    packet[16..20].copy_from_slice(&flow.remote_ip);
    packet[20..22].copy_from_slice(&51_000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&51_413u16.to_be_bytes());
    packet[32] = 0x50;
    packet[33] = 0x18;
    packet[40] = 19;
    packet[41..60].copy_from_slice(b"BitTorrent protocol");
    FlowSampleBatch {
        gateway_id: batch.gateway_id.clone(),
        boot_id: batch.boot_id.clone(),
        sequence: batch.sequence,
        sent_at: batch.sent_at,
        agent_version: batch.agent_version.clone(),
        protocol_version: PROTOCOL_VERSION,
        samples: vec![FlowSample {
            flow_id: format!("loadgen-bt-{}", batch.sequence),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 6,
                client_ip: flow.client_ip.clone(),
                remote_ip: flow.remote_ip.clone(),
                client_port: flow.client_port,
                remote_port: flow.remote_port,
                first_seen_unix_ms: flow.first_seen_unix_ms,
            }),
            packets: vec![SamplePacket {
                direction: Direction::Upload.into(),
                timestamp_unix_ms: flow.last_seen_unix_ms,
                original_length: 108,
                captured_length: 108,
                payload: packet,
            }],
            total_captured_bytes: 108,
        }],
    }
}

impl Config {
    fn parse(arguments: impl Iterator<Item = String>) -> Result<Self, Box<dyn Error>> {
        let mut address = None;
        let mut enrollment_token = None;
        let mut batches = 3;
        let mut scenario = Scenario::All;
        let mut boot_id = format!("loadgen-boot-{}", now_ms());
        let mut gateway_name = "netqmon-loadgen".to_owned();
        let mut start_ms = now_ms();
        let mut input = None;
        let mut rate = None;
        let mut flow_batch = 1;
        let mut concurrency = 1;
        let mut saturate = false;
        let mut out = None;
        let mut dry_run = false;
        let mut verify_replay = false;
        let mut identified_devices = false;
        let mut credential_in = None;
        let mut credential_out = None;
        let mut positional = Vec::new();
        let mut arguments = arguments.peekable();
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "--scenario" => {
                    let value = arguments.next().ok_or("--scenario requires a value")?;
                    scenario = Scenario::parse(&value)?;
                }
                "--input" => {
                    input = Some(PathBuf::from(
                        arguments.next().ok_or("--input requires a value")?,
                    ))
                }
                "--flow-batch" => {
                    flow_batch = arguments
                        .next()
                        .ok_or("--flow-batch requires a value")?
                        .parse()?;
                    if flow_batch == 0 {
                        return Err("--flow-batch must be positive".into());
                    }
                }
                "--concurrency" => {
                    concurrency = arguments
                        .next()
                        .ok_or("--concurrency requires a value")?
                        .parse()?;
                    if concurrency == 0 {
                        return Err("--concurrency must be positive".into());
                    }
                }
                "--rate" => {
                    rate = Some(
                        arguments
                            .next()
                            .ok_or("--rate requires a value")?
                            .parse::<f64>()?,
                    )
                }
                "--saturate" => saturate = true,
                "--identified-devices" => identified_devices = true,
                "--credential-in" => {
                    credential_in = Some(PathBuf::from(
                        arguments.next().ok_or("--credential-in requires a value")?,
                    ))
                }
                "--credential-out" => {
                    credential_out = Some(PathBuf::from(
                        arguments
                            .next()
                            .ok_or("--credential-out requires a value")?,
                    ))
                }
                "--out" => {
                    out = Some(PathBuf::from(
                        arguments.next().ok_or("--out requires a value")?,
                    ))
                }
                "--dry-run" => dry_run = true,
                "--verify-replay" => verify_replay = true,
                "--boot-id" => {
                    boot_id = arguments.next().ok_or("--boot-id requires a value")?;
                }
                "--gateway-name" => {
                    gateway_name = arguments.next().ok_or("--gateway-name requires a value")?;
                }
                "--start-ms" => {
                    let value = arguments.next().ok_or("--start-ms requires a value")?;
                    start_ms = value.parse()?;
                }
                "--help" | "-h" => {
                    print_usage();
                    std::process::exit(0);
                }
                value if value.starts_with('-') => {
                    return Err(format!("unknown option {value}").into());
                }
                value => positional.push(value.to_owned()),
            }
        }
        if let Some(value) = positional.first() {
            address = Some(value.clone());
        }
        if let Some(value) = positional.get(1) {
            enrollment_token = Some(value.clone());
        }
        if let Some(value) = positional.get(2) {
            batches = value.parse()?;
        }
        if !(scenario == Scenario::Replay && dry_run)
            && (address.is_none() || enrollment_token.is_none())
        {
            return Err("missing Collector address or enrollment token".into());
        }
        if verify_replay && scenario == Scenario::Replay {
            return Err("--verify-replay is only available for synthetic scenarios".into());
        }
        Ok(Self {
            address: address.unwrap_or_else(|| "127.0.0.1:0".to_owned()),
            enrollment_token: enrollment_token.unwrap_or_default(),
            batches,
            scenario,
            boot_id,
            gateway_name,
            start_ms,
            input,
            rate,
            flow_batch,
            concurrency,
            saturate,
            out,
            dry_run,
            verify_replay,
            identified_devices,
            credential_in,
            credential_out,
        })
    }
}

fn print_usage() {
    println!(
        "usage: netqmon-loadgen <collector-address> <enrollment-token> [batches] \
         [--scenario basic|pipeline|ipv6|dns|all|replay] [--input CSV] [--flow-batch N] [--concurrency N] [--rate FLOWS_PER_SEC|--saturate] \
         [--out JSON] [--dry-run] [--verify-replay] [--boot-id ID] [--gateway-name NAME] [--start-ms UNIX_MS] \
         [--credential-in JSON] [--credential-out JSON]"
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplayRow {
    session: String,
    domain: Option<String>,
    device: String,
    ip_version: u8,
    protocol: u8,
    first: u64,
    last: u64,
    packets: u64,
    bytes: u64,
}
fn parse_row(line: &str, has_domain: bool) -> Result<ReplayRow, String> {
    let c: Vec<_> = line.split(',').collect();
    if c.len() != 12 + usize::from(has_domain) || c[0].is_empty() || c[1].is_empty() {
        return Err("unexpected CSV field count or missing session/device".into());
    }
    let number = |i: usize| {
        c[i].parse::<u64>()
            .map_err(|_| format!("invalid integer field {}", i))
    };
    let ip = number(2)? as u8;
    let proto = number(3)? as u8;
    if ![4, 6].contains(&ip) || ![6, 17].contains(&proto) {
        return Err("unsupported IP version or protocol".into());
    }
    let first = number(5)?;
    let last = number(6)?;
    let packets = number(7)?;
    let bytes = number(8)?;
    if last < first || packets == 0 {
        return Err("invalid timestamp range or packet count".into());
    }
    Ok(ReplayRow {
        session: c[0].into(),
        domain: c
            .get(12)
            .filter(|domain| !domain.is_empty())
            .map(|domain| (*domain).into()),
        device: c[1].into(),
        ip_version: ip,
        protocol: proto,
        first,
        last,
        packets,
        bytes,
    })
}
fn csv_rows(path: &PathBuf) -> Result<(Vec<ReplayRow>, u64), Box<dyn Error>> {
    let text = fs::read_to_string(path)?;
    let mut lines = text.lines();
    let header = lines.next().ok_or("CSV is empty")?;
    const HEADER: &str = "session_id,device,ip_version,protocol,shape,first_ms,last_ms,packets,bytes,late_evidence,duplicate_batch,out_of_order";
    let has_domain = match header.strip_prefix(HEADER) {
        Some("") => false,
        Some(",domain") => true,
        _ => return Err("unexpected CSV header".into()),
    };
    let mut rows = Vec::new();
    let mut rejected = 0;
    for line in lines {
        match parse_row(line, has_domain) {
            Ok(row) => rows.push(row),
            Err(_) => rejected += 1,
        }
    }
    Ok((rows, rejected))
}
fn rate_deadline(flows_through_batch: usize, rate: f64) -> Duration {
    Duration::from_secs_f64((flows_through_batch - 1) as f64 / rate)
}

fn replay_batches(
    rows: &[ReplayRow],
    flow_batch: usize,
) -> impl Iterator<Item = (u64, usize, &[ReplayRow])> {
    rows.chunks(flow_batch)
        .enumerate()
        .map(move |(index, rows)| (index as u64 + 1, index * flow_batch, rows))
}

fn replay_buckets(rows: Vec<ReplayRow>, concurrency: usize) -> Vec<Vec<ReplayRow>> {
    if concurrency == 1 {
        return vec![rows];
    }
    let mut buckets = vec![Vec::new(); concurrency];
    for (index, row) in rows.into_iter().enumerate() {
        buckets[index % concurrency].push(row);
    }
    buckets
}

fn replay_batch(
    boot_id: &str,
    gateway_id: &str,
    sequence: u64,
    flow_offset: usize,
    stride: usize,
    rows: &[ReplayRow],
    identified_devices: bool,
) -> TelemetryBatch {
    let mut batch = TelemetryBatch {
        gateway_id: gateway_id.into(),
        boot_id: boot_id.into(),
        sequence,
        sent_at: rows.iter().map(|row| row.last).max().unwrap(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        protocol_version: PROTOCOL_VERSION,
        flows: Vec::with_capacity(rows.len()),
        device_observations: Vec::with_capacity(rows.len()),
        ..TelemetryBatch::default()
    };
    for (index, row) in rows.iter().enumerate() {
        let flow_number = (flow_offset + index * stride) as u64 + 1;
        let client = replay_client_ip(flow_number, row.ip_version);
        let remote = replay_remote_ip(flow_number, row.ip_version);
        let client_mac = [2, 0, 0, 0, 0, (flow_number % 254 + 1) as u8];
        let client_mac = identified_devices.then_some(client_mac);
        if let Some(domain) = &row.domain {
            let mut observation = dns_a(client.clone(), domain, remote.clone(), row.first);
            if row.ip_version == 6 {
                observation.record_type = DnsRecordType::Aaaa as i32;
            }
            batch.dns_observations.push(observation);
        }
        let lifecycle = if row.last.saturating_add(5 * 60_000) < now_ms() {
            FlowLifecycle::Ended
        } else {
            FlowLifecycle::Active
        };
        let mut delta = flow(
            client.clone(),
            40000 + (flow_number % 20000) as u32,
            remote,
            443,
            Direction::Upload,
            row.bytes,
            0,
            row.last,
            lifecycle,
            client_mac,
        );
        delta.protocol = row.protocol as u32;
        delta.packets = row.packets;
        delta.first_seen_unix_ms = row.first;
        batch.flows.push(delta);
        let device_mac = client_mac.unwrap_or([2, 0, 0, 0, 0, (flow_number % 254 + 1) as u8]);
        batch
            .device_observations
            .push(device(device_mac, client, &row.device, row.last));
    }
    batch
}
async fn replay(config: Config) -> Result<(), Box<dyn Error>> {
    let mut config = config;
    if config.rate.is_some_and(|r| !r.is_finite() || r <= 0.0) {
        return Err("--rate must be positive".into());
    }
    if config.saturate && config.rate.is_some() {
        return Err("--rate and --saturate are mutually exclusive".into());
    }
    let input = config
        .input
        .as_ref()
        .ok_or("--scenario replay requires --input")?;
    let (mut rows, rejected) = csv_rows(input)?;
    rows.dedup_by(|row, prior| row.session == prior.session);
    let begin = tokio::time::Instant::now();
    let enrollment = if config.dry_run {
        None
    } else {
        Some(enroll_with_credentials(&mut config).await?)
    };
    let buckets = replay_buckets(rows, config.concurrency);
    let workers = buckets
        .iter()
        .enumerate()
        .map(|(index, rows)| run_replay_worker(&config, enrollment.as_ref(), begin, index, rows));
    let mut totals = ReplayStats {
        errors: rejected,
        ..ReplayStats::default()
    };
    for stats in futures_util::future::try_join_all(workers).await? {
        totals.lat.extend(stats.lat);
        for (status, count) in stats.statuses {
            *totals.statuses.entry(status).or_default() += count;
        }
        totals.errors += stats.errors;
        totals.packets += stats.packets;
        totals.sent += stats.sent;
        totals.last_sequence = totals.last_sequence.max(stats.last_sequence);
    }
    let ReplayStats {
        mut lat,
        statuses,
        errors,
        packets,
        sent,
        last_sequence,
    } = totals;
    let elapsed = begin.elapsed().as_secs_f64();
    lat.sort_by(f64::total_cmp);
    let percentile = |p: f64| {
        if lat.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::json!(lat[((lat.len() - 1) as f64 * p).floor() as usize])
        }
    };
    let mut record = serde_json::json!({"sessions_sent":sent,"deltas_sent":sent,"packets":packets,"elapsed_sec":elapsed,"achieved_rate":if !config.dry_run && elapsed>0.0{serde_json::json!(sent as f64/elapsed)}else{serde_json::Value::Null},"requested_rate":config.rate,"mode":if config.saturate{"saturate"}else if config.rate.is_some(){"rate"}else{"unlimited"},"latency_p50_ms":percentile(0.50),"latency_p95_ms":percentile(0.95),"latency_p99_ms":percentile(0.99),"errors":errors,"rejected_rows":rejected,"status_counts":statuses,"label":"non-official: macOS arm64, no cgroup limit","backlog":if config.saturate{serde_json::json!(0)}else{serde_json::Value::Null}});
    if config.concurrency > 1 {
        record["concurrency"] = serde_json::json!(config.concurrency);
    }
    if config.dry_run {
        record["sequence_first"] = serde_json::json!(last_sequence.map(|_| 1));
        record["sequence_last"] = serde_json::json!(last_sequence);
    }
    let output = serde_json::to_string_pretty(&record)?;
    if let Some(path) = config.out {
        fs::write(path, &output)?;
    }
    println!("{output}");
    Ok(())
}

#[derive(Default)]
struct ReplayStats {
    lat: Vec<f64>,
    statuses: std::collections::BTreeMap<String, u64>,
    errors: u64,
    packets: u64,
    sent: u64,
    last_sequence: Option<u64>,
}

async fn run_replay_worker(
    config: &Config,
    enrollment: Option<&EnrollResponse>,
    begin: tokio::time::Instant,
    worker_index: usize,
    rows: &[ReplayRow],
) -> Result<ReplayStats, Box<dyn Error>> {
    let boot_id = if config.concurrency == 1 {
        config.boot_id.clone()
    } else {
        format!("{}-w{worker_index}", config.boot_id)
    };
    let mut lat = Vec::<f64>::new();
    let mut statuses = std::collections::BTreeMap::<String, u64>::new();
    let mut errors = 0;
    let mut packets = 0u64;
    let mut sent = 0u64;
    let mut last_sequence = None;
    for (sequence, flow_offset, rows) in replay_batches(rows, config.flow_batch) {
        last_sequence = Some(sequence);
        let flow_count = rows.len() as u64;
        packets += rows.iter().map(|row| row.packets).sum::<u64>();
        if let Some(rate) = config.rate.filter(|_| !config.dry_run) {
            let last_index = worker_index + (flow_offset + rows.len() - 1) * config.concurrency;
            let deadline = rate_deadline(last_index + 1, rate);
            tokio::time::sleep_until(begin + deadline).await;
        }
        if let Some(auth) = enrollment {
            let b = replay_batch(
                &boot_id,
                &auth.gateway_id,
                sequence,
                worker_index + flow_offset * config.concurrency,
                config.concurrency,
                rows,
                config.identified_devices,
            );
            let encoded = encode_telemetry_batch(&b, 1)?;
            let headers = telemetry_headers(&auth.agent_token, encoded.encoding.http_value());
            let started = tokio::time::Instant::now();
            let result = post(
                &config.address,
                "/v1/ingest/telemetry",
                &headers,
                &encoded.body,
            )
            .await;
            lat.push(started.elapsed().as_secs_f64() * 1000.0);
            match result {
                Ok((status, _)) => {
                    *statuses.entry(status.to_string()).or_default() += 1;
                    if status == 200 || status == 204 {
                        sent += flow_count
                    } else {
                        errors += flow_count
                    }
                }
                Err(_) => errors += flow_count,
            }
        } else {
            sent += flow_count;
            *statuses.entry("dry_run".into()).or_default() += 1;
        }
    }
    Ok(ReplayStats {
        lat,
        statuses,
        errors,
        packets,
        sent,
        last_sequence,
    })
}

fn telemetry_headers(
    agent_token: &str,
    content_encoding: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Content-Type", "application/x-protobuf".to_owned()),
        ("Authorization", format!("Bearer {agent_token}")),
    ];
    if let Some(encoding) = content_encoding {
        headers.push(("Content-Encoding", encoding.to_owned()));
    }
    headers
}

async fn enroll_with_credentials(config: &mut Config) -> Result<EnrollResponse, Box<dyn Error>> {
    if let Some(path) = config.credential_in.clone() {
        let credentials = read_credentials(&path)?;
        config.boot_id = credentials.boot_id.clone();
        println!(
            "netqmon-loadgen reused credentials for gateway {} from {}",
            credentials.gateway_id,
            path.display()
        );
        return Ok(credentials.into_enrollment());
    }
    let enrollment = enroll(config).await?;
    if let Some(path) = config.credential_out.as_ref() {
        write_credentials(path, config, &enrollment)?;
        println!("netqmon-loadgen wrote credentials to {}", path.display());
    }
    Ok(enrollment)
}

async fn enroll(config: &Config) -> Result<EnrollResponse, Box<dyn Error>> {
    let request = EnrollRequest {
        enrollment_token: config.enrollment_token.clone(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: config.boot_id.clone(),
        gateway_name: config.gateway_name.clone(),
    };
    let (status, body) = post(
        &config.address,
        "/v1/ingest/enroll",
        &[("Content-Type", "application/x-protobuf".to_owned())],
        &request.encode_to_vec(),
    )
    .await?;
    if status != 200 {
        return Err(format!("enrollment returned HTTP {status}").into());
    }
    Ok(EnrollResponse::decode(body.as_slice())?)
}

fn batch(config: &Config, gateway_id: &str, sequence: u64) -> TelemetryBatch {
    let timestamp = config.start_ms + sequence * 1_000;
    let mut flows = Vec::new();
    let mut dns_observations = Vec::new();
    let device_observations = vec![
        device(
            [0x02, 0x00, 0x00, 0x00, 0x16, 0x01],
            ipv4(192, 0, 2, 10),
            "loadgen-laptop",
            timestamp,
        ),
        device(
            [0x02, 0x00, 0x00, 0x00, 0x16, 0x02],
            ipv6("2001:db8:22::10"),
            "loadgen-phone",
            timestamp,
        ),
    ];
    let lifecycle = if sequence == config.batches {
        FlowLifecycle::Ended
    } else {
        FlowLifecycle::Active
    };

    if config.scenario.includes_pipeline() {
        add_pipeline_traffic(
            &mut dns_observations,
            &mut flows,
            sequence,
            timestamp,
            lifecycle,
        );
    }

    if config.scenario.includes_dns() {
        add_dns_classification_traffic(
            &mut dns_observations,
            &mut flows,
            sequence,
            timestamp,
            lifecycle,
        );
    }

    if config.scenario.includes_ipv6() {
        add_ipv6_traffic(
            &mut dns_observations,
            &mut flows,
            sequence,
            timestamp,
            lifecycle,
        );
    }

    for flow in &mut flows {
        flow.first_seen_unix_ms = config.start_ms + 800;
    }

    TelemetryBatch {
        gateway_id: gateway_id.to_owned(),
        boot_id: config.boot_id.clone(),
        sequence,
        sent_at: timestamp,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows,
        dns_observations,
        device_observations,
        device_discovery_observations: Vec::new(),
        health: Some(AgentHealth {
            observed_at_unix_ms: timestamp,
            uptime_seconds: sequence,
            tracked_flows: 3,
            kernel_version: "loadgen".to_owned(),
            openwrt_version: "synthetic".to_owned(),
            hardware_flow_offload: OffloadStatus::Disabled as i32,
            capture_interface: "synthetic0".to_owned(),
            interface_rx_bytes: 10_000 + sequence * 100,
            interface_tx_bytes: 20_000 + sequence * 100,
            interface_rx_packets: 100 + sequence,
            interface_tx_packets: 200 + sequence,
            interface_delta_bytes: 1_000,
            interface_delta_packets: 10,
            flow_delta_bytes: 1_000,
            flow_delta_packets: 10,
            interface_counter_sanity: CounterSanityStatus::Ok as i32,
            ..AgentHealth::default()
        }),
        probe_results: Vec::new(),
    }
}

fn add_pipeline_traffic(
    dns_observations: &mut Vec<DnsObservation>,
    flows: &mut Vec<FlowDelta>,
    sequence: u64,
    timestamp: u64,
    lifecycle: FlowLifecycle,
) {
    dns_observations.push(dns_a(
        ipv4(192, 0, 2, 10),
        "www.youtube.com",
        ipv4(203, 0, 113, 10),
        timestamp,
    ));
    flows.push(flow(
        ipv4(192, 0, 2, 10),
        50_000,
        ipv4(203, 0, 113, 10),
        443,
        Direction::Upload,
        1_200 + sequence * 10,
        9_000 + sequence * 20,
        timestamp,
        lifecycle,
        Some([0x02, 0x00, 0x00, 0x00, 0x16, 0x01]),
    ));
    flows.push(flow(
        ipv4(192, 0, 2, 10),
        51_000,
        ipv4(198, 51, 100, 77),
        51_413,
        Direction::Upload,
        4_000 + sequence * 30,
        7_500 + sequence * 40,
        timestamp,
        lifecycle,
        Some([0x02, 0x00, 0x00, 0x00, 0x16, 0x01]),
    ));
}

fn add_dns_classification_traffic(
    dns_observations: &mut Vec<DnsObservation>,
    flows: &mut Vec<FlowDelta>,
    sequence: u64,
    timestamp: u64,
    lifecycle: FlowLifecycle,
) {
    dns_observations.push(dns_a(
        ipv4(192, 0, 2, 10),
        "github.com",
        ipv4(203, 0, 113, 20),
        timestamp,
    ));
    flows.push(flow(
        ipv4(192, 0, 2, 10),
        52_000,
        ipv4(203, 0, 113, 20),
        443,
        Direction::Upload,
        2_000 + sequence * 20,
        3_000 + sequence * 30,
        timestamp,
        lifecycle,
        Some([0x02, 0x00, 0x00, 0x00, 0x16, 0x01]),
    ));
}

fn add_ipv6_traffic(
    dns_observations: &mut Vec<DnsObservation>,
    flows: &mut Vec<FlowDelta>,
    sequence: u64,
    timestamp: u64,
    lifecycle: FlowLifecycle,
) {
    dns_observations.push(DnsObservation {
        client_ip: ipv6("2001:db8:22::10"),
        domain: "claude.ai".to_owned(),
        answer_ip: ipv6("2001:db8:22::443"),
        record_type: DnsRecordType::Aaaa as i32,
        ttl_seconds: 300,
        observed_at_unix_ms: timestamp,
    });
    flows.push(flow(
        ipv6("2001:db8:22::10"),
        53_000,
        ipv6("2001:db8:22::443"),
        443,
        Direction::Upload,
        1_500 + sequence * 15,
        4_500 + sequence * 45,
        timestamp,
        lifecycle,
        Some([0x02, 0x00, 0x00, 0x00, 0x16, 0x02]),
    ));
}

fn device(mac: [u8; 6], ip: Vec<u8>, hostname: &str, timestamp: u64) -> DeviceObservation {
    DeviceObservation {
        mac: mac.to_vec(),
        ip,
        hostname: hostname.to_owned(),
        last_seen_unix_ms: timestamp,
        dhcp: None,
    }
}

fn dns_a(client_ip: Vec<u8>, domain: &str, answer_ip: Vec<u8>, timestamp: u64) -> DnsObservation {
    DnsObservation {
        client_ip,
        domain: domain.to_owned(),
        answer_ip,
        record_type: DnsRecordType::A as i32,
        ttl_seconds: 300,
        observed_at_unix_ms: timestamp,
    }
}

#[allow(clippy::too_many_arguments)]
fn flow(
    client_ip: Vec<u8>,
    client_port: u32,
    remote_ip: Vec<u8>,
    remote_port: u32,
    direction: Direction,
    upload_bytes: u64,
    download_bytes: u64,
    timestamp: u64,
    lifecycle: FlowLifecycle,
    client_mac: Option<[u8; 6]>,
) -> FlowDelta {
    FlowDelta {
        ip_version: if client_ip.len() == 16 { 6 } else { 4 },
        protocol: 6,
        client_ip,
        client_port,
        remote_ip,
        remote_port,
        direction: direction as i32,
        upload_bytes,
        download_bytes,
        packets: 6,
        last_seen_unix_ms: timestamp,
        lifecycle: lifecycle as i32,
        client_mac: client_mac.map_or_else(Vec::new, |mac| mac.to_vec()),
        protocol_hint: String::new(),
        ..FlowDelta::default()
    }
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Vec<u8> {
    Ipv4Addr::new(a, b, c, d).octets().to_vec()
}

fn ipv6(value: &str) -> Vec<u8> {
    value
        .parse::<Ipv6Addr>()
        .expect("hard-coded IPv6 address must be valid")
        .octets()
        .to_vec()
}

fn replay_client_ip(seq: u64, ip_version: u8) -> Vec<u8> {
    if ip_version == 6 {
        ipv6(&format!(
            "2001:db8::{:x}:{:x}",
            (seq >> 16) & 0xffff,
            seq & 0xffff
        ))
    } else {
        ipv4(10, 0, ((seq / 250) % 250) as u8, ((seq % 250) + 1) as u8)
    }
}

fn replay_remote_ip(seq: u64, ip_version: u8) -> Vec<u8> {
    if ip_version == 6 {
        ipv6("2001:db8:ffff::1")
    } else {
        ipv4(198, 51, 100, ((seq % 250) + 1) as u8)
    }
}

async fn post(
    address: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, Vec<u8>), Box<dyn Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(body).await?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    parse_response(&response)
}

fn parse_response(response: &[u8]) -> Result<(u16, Vec<u8>), Box<dyn Error>> {
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("HTTP response has no header terminator")?;
    let headers = std::str::from_utf8(&response[..separator])?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("HTTP response has no status")?
        .parse()?;
    Ok((status, response[separator + 4..].to_vec()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    #[test]
    fn fixed_input_partitions_sessions_stably() {
        let row = "s00000001,device-01,6,17,quic,10,20,3,42,0,0,0";
        let a = parse_row(row, false).unwrap();
        let b = parse_row(row, false).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.session, "s00000001");
    }
    #[test]
    fn rate_deadlines_do_not_exceed_configured_window_budget() {
        let rate = 200.0;
        let deadlines: Vec<_> = (1..=1000).map(|i| rate_deadline(i, rate)).collect();
        for pair in deadlines.windows(2) {
            assert!(pair[1] >= pair[0]);
        }
        assert_eq!(deadlines[999], Duration::from_millis(4995));
    }
    #[test]
    fn replay_splits_batches_and_keeps_the_remainder() {
        let row = parse_row("s1,d1,4,6,tls,1,2,3,4,0,0,0", false).unwrap();
        let rows = vec![row; 5];
        let batches: Vec<_> = replay_batches(&rows, 2)
            .map(|(sequence, offset, rows)| (sequence, offset, rows.len()))
            .collect();
        assert_eq!(batches, [(1, 0, 2), (2, 2, 2), (3, 4, 1)]);
    }

    fn numbered_replay_rows(count: usize) -> Vec<ReplayRow> {
        (0..count)
            .map(|index| parse_row(&format!("s{index},d1,4,6,tls,1,2,3,4,0,0,0"), false).unwrap())
            .collect()
    }

    #[test]
    fn replay_buckets_distribute_remainder_in_input_order() {
        let buckets = replay_buckets(numbered_replay_rows(8), 3);
        let sessions: Vec<Vec<_>> = buckets
            .iter()
            .map(|bucket| bucket.iter().map(|row| row.session.as_str()).collect())
            .collect();
        assert_eq!(
            sessions,
            [
                vec!["s0", "s3", "s6"],
                vec!["s1", "s4", "s7"],
                vec!["s2", "s5"]
            ]
        );
    }

    #[test]
    fn replay_concurrency_one_matches_default() {
        let parse =
            |args: &[&str]| Config::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
        assert_eq!(parse(&["--scenario", "replay", "--dry-run"]).concurrency, 1);
        let explicit = parse(&["--scenario", "replay", "--dry-run", "--concurrency", "1"]);
        let rows = numbered_replay_rows(5);
        assert_eq!(replay_buckets(rows.clone(), explicit.concurrency), [rows]);
    }

    #[test]
    fn replay_concurrent_batches_keep_worker_sequence_and_partial_batches() {
        let buckets = replay_buckets(numbered_replay_rows(11), 2);
        for (worker, rows) in buckets.iter().enumerate() {
            let boot_id = format!("boot-w{worker}");
            let batches: Vec<_> = replay_batches(rows, 2)
                .map(|(sequence, offset, rows)| {
                    replay_batch(
                        &boot_id,
                        "gateway",
                        sequence,
                        worker + offset * 2,
                        2,
                        rows,
                        false,
                    )
                })
                .collect();
            assert_eq!(
                batches.iter().map(|b| b.sequence).collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(
                batches.iter().map(|b| b.flows.len()).collect::<Vec<_>>(),
                [2, 2, 2 - worker]
            );
            assert!(batches.iter().all(|b| b.boot_id == boot_id));
            for (index, flow) in batches.iter().flat_map(|b| &b.flows).enumerate() {
                assert_eq!(flow.client_port, 40001 + (worker + 2 * index) as u32);
            }
        }
    }

    #[test]
    fn replay_rate_counts_flows_including_the_partial_batch() {
        let row = parse_row("s1,d1,4,6,tls,1,2,3,4,0,0,0", false).unwrap();
        let rows = vec![row; 5];
        let deadlines: Vec<_> = replay_batches(&rows, 2)
            .map(|(_, offset, rows)| rate_deadline(offset + rows.len(), 10.0))
            .collect();
        assert_eq!(deadlines, [100, 300, 400].map(Duration::from_millis));
    }

    #[test]
    fn replay_default_batch_matches_legacy_wire_bytes_without_domain() {
        let config = Config::parse(
            ["--scenario", "replay", "--dry-run"]
                .map(str::to_owned)
                .into_iter(),
        )
        .unwrap();
        assert_eq!(config.flow_batch, 1);
        let row = parse_row("s1,d1,4,6,tls,1,2,3,4,0,0,0", false).unwrap();
        let client = replay_client_ip(2, 4);
        let remote = replay_remote_ip(2, 4);
        let mut delta = flow(
            client.clone(),
            40002,
            remote,
            443,
            Direction::Upload,
            4,
            0,
            2,
            FlowLifecycle::Ended,
            None,
        );
        delta.protocol = 6;
        delta.packets = 3;
        delta.first_seen_unix_ms = 1;
        let legacy = TelemetryBatch {
            gateway_id: "gateway".into(),
            boot_id: config.boot_id.clone(),
            sequence: 2,
            sent_at: 2,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            protocol_version: PROTOCOL_VERSION,
            flows: vec![delta],
            device_observations: vec![device([2, 0, 0, 0, 0, 3], client, "d1", 2)],
            ..TelemetryBatch::default()
        };
        let actual = replay_batch(&config.boot_id, "gateway", 2, 1, 1, &[row], false);
        assert!(actual.dns_observations.is_empty());
        assert_eq!(
            encode_telemetry_batch(&actual, 1).unwrap().body,
            encode_telemetry_batch(&legacy, 1).unwrap().body
        );
    }

    #[test]
    fn replay_dns_stays_with_its_flow_in_each_batch() {
        let config = Config::parse(
            ["--scenario", "replay", "--dry-run"]
                .map(str::to_owned)
                .into_iter(),
        )
        .unwrap();
        let rows = [
            parse_row("s1,d1,4,6,tls,1,2,3,4,0,0,0,example.net", true).unwrap(),
            parse_row("s2,d1,4,6,tls,1,2,3,4,0,0,0,", true).unwrap(),
            parse_row("s3,d1,6,6,tls,1,2,3,4,0,0,0,example.org", true).unwrap(),
        ];
        for (sequence, offset, rows) in replay_batches(&rows, 2) {
            let batch = replay_batch(&config.boot_id, "gateway", sequence, offset, 1, rows, false);
            assert_eq!(batch.flows.len(), rows.len());
            assert_eq!(batch.dns_observations.len(), 1);
            let dns = &batch.dns_observations[0];
            let number = offset as u64 + 1;
            assert_eq!(dns.client_ip, replay_client_ip(number, rows[0].ip_version));
            assert_eq!(dns.answer_ip, replay_remote_ip(number, rows[0].ip_version));
            assert_eq!(dns.domain, rows[0].domain.as_deref().unwrap());
            assert_eq!(dns.observed_at_unix_ms, rows[0].first);
        }
    }

    #[test]
    fn credential_flags_parse_independently_and_together() {
        let parse =
            |args: &[&str]| Config::parse(args.iter().map(|arg| (*arg).to_owned())).unwrap();
        let out_only = parse(&[
            "--scenario",
            "replay",
            "--dry-run",
            "--credential-out",
            "a.json",
        ]);
        assert_eq!(
            out_only.credential_out.as_deref(),
            Some(std::path::Path::new("a.json"))
        );
        assert_eq!(out_only.credential_in, None);
        let in_only = parse(&[
            "--scenario",
            "replay",
            "--dry-run",
            "--credential-in",
            "a.json",
        ]);
        assert_eq!(
            in_only.credential_in.as_deref(),
            Some(std::path::Path::new("a.json"))
        );
        assert_eq!(in_only.credential_out, None);
        let both = parse(&[
            "--scenario",
            "replay",
            "--dry-run",
            "--credential-in",
            "in.json",
            "--credential-out",
            "out.json",
        ]);
        assert_eq!(
            both.credential_in.as_deref(),
            Some(std::path::Path::new("in.json"))
        );
        assert_eq!(
            both.credential_out.as_deref(),
            Some(std::path::Path::new("out.json"))
        );
        for flag in ["--credential-in", "--credential-out"] {
            assert!(Config::parse([flag].map(str::to_owned).into_iter()).is_err());
        }
    }

    #[test]
    fn credential_file_round_trips_without_network() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.json");
        let config = Config::parse(
            [
                "--scenario",
                "replay",
                "--dry-run",
                "--boot-id",
                "boot-seed",
            ]
            .map(str::to_owned)
            .into_iter(),
        )
        .unwrap();
        let enrollment = EnrollResponse {
            gateway_id: "gw-1".into(),
            agent_token: "secret-token".into(),
            protocol_version: PROTOCOL_VERSION,
        };
        write_credentials(&path, &config, &enrollment).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["gateway_id"], "gw-1");
        assert_eq!(parsed["agent_token"], "secret-token");
        assert_eq!(parsed["boot_id"], "boot-seed");
        let reused = read_credentials(&path).unwrap();
        assert_eq!(reused.gateway_id, "gw-1");
        assert_eq!(reused.agent_token, "secret-token");
        assert_eq!(reused.boot_id, "boot-seed");
        let expected = Credentials::from_enrollment(&config, &enrollment);
        assert_eq!(reused, expected);
        assert_eq!(
            Credentials::from_json(&reused.to_json().unwrap()).unwrap(),
            expected
        );
        assert_eq!(reused.into_enrollment(), enrollment);
    }

    #[test]
    fn credential_json_rejects_incomplete_payloads() {
        assert!(Credentials::from_json(r#"{"gateway_id":"gw","boot_id":"b"}"#).is_err());
        assert!(
            Credentials::from_json(
                r#"{"gateway_id":"gw","agent_token":"t","boot_id":"","address":"x"}"#
            )
            .is_err()
        );
        assert!(Credentials::from_json("not json").is_err());
    }

    #[test]
    fn malformed_csv_row_is_rejected_and_countable() {
        let lines = ["s1,d1,4,6,tls,1,2,3,4,0,0,0", "broken"];
        let parsed: Vec<_> = lines.iter().map(|line| parse_row(line, false)).collect();
        assert_eq!(parsed.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(parsed.iter().filter(|r| r.is_err()).count(), 1);
    }

    #[test]
    fn telemetry_headers_include_content_encoding_when_present() {
        let compressed = telemetry_headers("tok-1", Some("zstd"));
        assert!(compressed.contains(&("Content-Encoding", "zstd".to_owned())));
        let plain = telemetry_headers("tok-1", None);
        assert!(!plain.iter().any(|(k, _)| *k == "Content-Encoding"));
    }

    #[test]
    fn replay_addresses_are_valid_at_boundary_sequences() {
        for seq in [0, 1, 65_535, 65_536, 100_000, u32::MAX as u64, 70_000] {
            for address in [replay_client_ip(seq, 4), replay_remote_ip(seq, 4)] {
                assert_eq!(address.len(), 4);
                let _ = Ipv4Addr::from(<[u8; 4]>::try_from(address.as_slice()).unwrap());
            }
            for address in [replay_client_ip(seq, 6), replay_remote_ip(seq, 6)] {
                assert_eq!(address.len(), 16);
                let _ = Ipv6Addr::from(<[u8; 16]>::try_from(address.as_slice()).unwrap());
            }
        }
        assert_eq!(
            Ipv6Addr::from(<[u8; 16]>::try_from(replay_client_ip(65_536, 6).as_slice()).unwrap()),
            "2001:db8::1:0".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(replay_client_ip(70_000, 6).len(), 16);
    }
}

#[test]
fn replay_reports_historical_rows_ended_and_fresh_rows_active() {
    let config = Config::parse(
        ["--scenario", "replay", "--dry-run"]
            .map(str::to_owned)
            .into_iter(),
    )
    .unwrap();
    let now = now_ms();
    let old = parse_row(
        &format!(
            "s1,d1,4,6,tls,{},{},3,4,0,0,0",
            now - 3_600_000,
            now - 3_500_000
        ),
        false,
    )
    .unwrap();
    let fresh = parse_row(
        &format!("s2,d1,4,6,tls,{},{},3,4,0,0,0", now - 1_000, now),
        false,
    )
    .unwrap();
    let batch = replay_batch(&config.boot_id, "gateway", 1, 0, 1, &[old, fresh], false);
    assert_eq!(batch.flows[0].lifecycle, FlowLifecycle::Ended as i32);
    assert_eq!(batch.flows[1].lifecycle, FlowLifecycle::Active as i32);
}
