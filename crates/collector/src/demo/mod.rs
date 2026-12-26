pub(crate) mod behaviors;
pub(crate) mod geo;
pub(crate) mod policies;
pub(crate) mod quality;
pub(crate) mod seed;

use std::collections::HashMap;
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Json;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use netqmon_classifier_client::EntityKind;
use serde::Serialize;
use serde_json::json;
use tokio::sync::broadcast;

use crate::classifier::{EntityMetadata, IconMetadata};
use crate::realtime::{
    ActiveFlowSnapshot, GatewayHealthSnapshot, RealtimeEvent, RealtimeSnapshot, ScopedThroughput,
    Throughput, ThroughputPoint, TopologySegmentSnapshot, TopologySummarySnapshot, format_ip,
    format_mac,
};
use crate::{CollectorState, unix_time_ms};
use seed::{
    DEMO_AGENT_VERSION, DEMO_APPS, DEMO_DEVICES, DEMO_KERNEL_VERSION, DEMO_OPENWRT_VERSION,
    effective_app_for_edition, find_demo_app,
};

pub(crate) const DEMO_EDITION_COOKIE: &str = "netqmon_demo_edition";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DemoEdition {
    Community,
    #[default]
    Pro,
}

impl DemoEdition {
    pub(crate) fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "community" | "free" => Some(Self::Community),
            "pro" => Some(Self::Pro),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Pro => "pro",
        }
    }
}

/// Resolves the requested Demo edition from the `X-Netqmon-Demo-Edition` header
/// or `netqmon_demo_edition` cookie, defaulting to `Pro`.
pub(crate) fn resolve_demo_edition(headers: &HeaderMap) -> DemoEdition {
    if let Some(raw) = headers
        .get("x-netqmon-demo-edition")
        .and_then(|v| v.to_str().ok())
        && let Some(edition) = DemoEdition::from_str_opt(raw)
    {
        return edition;
    }
    for cookie_header in headers.get_all(header::COOKIE) {
        let Ok(raw) = cookie_header.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name == DEMO_EDITION_COOKIE
                && let Some(edition) = DemoEdition::from_str_opt(value)
            {
                return edition;
            }
        }
    }
    DemoEdition::Pro
}

/// Real measured 24h comparison metrics between the Demo's Pro and Community editions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DemoComparisonSummary {
    pub(crate) pro_recognized_pct: u8,
    pub(crate) community_recognized_pct: u8,
    pub(crate) pro_app_count: usize,
    pub(crate) community_app_count: usize,
    pub(crate) pro_detailed_devices: usize,
    pub(crate) community_detailed_devices: usize,
    pub(crate) total_devices: usize,
}

const DEMO_TICK_INTERVAL: Duration = Duration::from_secs(1);
const MAX_HISTORY_POINTS: usize = 900;
const EVENT_CHANNEL_CAPACITY: usize = 128;

/// Deterministic 64-bit mixer (SplitMix64).
pub(crate) fn hash64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Simple deterministic string hash (FNV-1a 64-bit).
pub(crate) fn hash_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Float in [0.0, 1.0) for a given integer grid index.
fn rand_at_grid(seed: u64, index: i64) -> f64 {
    let combined = seed.wrapping_add((index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let h = hash64(combined);
    (h >> 11) as f64 / ((1u64 << 53) as f64)
}

/// C1 continuous smooth cubic noise at time `t_sec` with grid scale `scale_sec`.
pub(crate) fn smooth_noise(seed: u64, t_sec: f64, scale_sec: f64) -> f64 {
    let p = t_sec / scale_sec;
    let idx = p.floor() as i64;
    let u = p - idx as f64;
    let w = u * u * (3.0 - 2.0 * u);
    let v0 = rand_at_grid(seed, idx);
    let v1 = rand_at_grid(seed, idx + 1);
    v0 + (v1 - v0) * w
}

/// Continuous multi-octave non-periodic factor with smooth heavy-tail bursts.
#[allow(clippy::too_many_arguments)]
fn generate_direction_factor(
    seed: u64,
    t_sec: f64,
    macro_scale: f64,
    burst_scale: f64,
    micro_scale: f64,
    burst_intensity: f64,
    micro_intensity: f64,
    baseline_floor: f64,
) -> f64 {
    let n_base = smooth_noise(seed ^ 0x1111_2222_3333_4444, t_sec, macro_scale);
    let n_burst = smooth_noise(seed ^ 0x5555_6666_7777_8888, t_sec, burst_scale);
    let n_micro = smooth_noise(seed ^ 0x9999_AAAA_BBBB_CCCC, t_sec, micro_scale);
    let n_jit = smooth_noise(seed ^ 0xDDDD_EEEE_FFFF_0000, t_sec, 2.0);

    let b = (n_burst - 0.45).max(0.0) / 0.55;
    let burst_curve = b * b * burst_intensity;

    let m = (n_micro - 0.55).max(0.0) / 0.45;
    let micro_curve = m * m * micro_intensity;

    let jitter = 0.88 + 0.24 * n_jit;
    let base = baseline_floor + (1.0 - baseline_floor) * n_base;

    (base * (1.0 + burst_curve + micro_curve) * jitter).max(0.02)
}

/// Returns true if netqmon is configured to run in Demo Mode.
pub fn demo_mode() -> bool {
    env::var("NETQMON_DEMO_MODE")
        .ok()
        .as_deref()
        .is_some_and(is_demo_mode_val)
}

fn is_demo_mode_val(val: &str) -> bool {
    let s = val.trim();
    s.eq_ignore_ascii_case("true") || s == "1"
}

/// Formatted HTTP 403 response for mutating operations in Demo Mode.
pub(crate) fn read_only_rejection() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": {
                "code": "demo_read_only",
                "message": "This demo environment is read-only."
            }
        })),
    )
        .into_response()
}

struct DemoGatewayMeta {
    agent_version: String,
    kernel_version: String,
    openwrt_version: String,
}

#[derive(Clone, Debug)]
pub(crate) struct DemoClientProfile {
    pub(crate) ip: String,
    pub(crate) mac: Option<String>,
    device_type: String,
    up_weight: f64,
    down_weight: f64,
    internal_ratio: f64,
    tunnel_ratio: f64,
    seed: u64,
}

#[derive(Clone, Debug)]
struct DemoAppProfile {
    id: String,
    weight: f64,
    seed: u64,
}

struct DemoTrafficFrame {
    total: Throughput,
    internet: Throughput,
    internal: Throughput,
    tunnel: Throughput,
    clients: HashMap<String, Throughput>,
    client_scopes: HashMap<String, ScopedThroughput>,
    applications: HashMap<String, Throughput>,
}

pub(crate) struct DemoRealtimeProvider {
    current_snapshot: Arc<RwLock<Arc<RealtimeSnapshot>>>,
    sender: broadcast::Sender<RealtimeEvent>,
    _task: tokio::task::JoinHandle<()>,
}

impl DemoRealtimeProvider {
    #[cfg(test)]
    pub(crate) fn start(state: &CollectorState) -> Arc<Self> {
        Self::start_for_edition(state, DemoEdition::Pro)
    }

    pub(crate) fn start_for_edition(state: &CollectorState, edition: DemoEdition) -> Arc<Self> {
        let (sender, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (initial_snapshot, gateway_meta, clients, apps, base_up, base_down, flows) = {
            let inner = state.lock();
            Self::build_baseline(inner.storage.connection(), edition)
        };

        let current_snapshot = Arc::new(RwLock::new(Arc::new(initial_snapshot)));
        let snapshot_ref = Arc::clone(&current_snapshot);
        let sender_clone = sender.clone();

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(DEMO_TICK_INTERVAL);
            let total_rx = AtomicU64::new(68_000_000_000);
            let total_tx = AtomicU64::new(18_500_000_000);

            loop {
                ticker.tick().await;
                let now = unix_time_ms();
                let snapshot = Arc::new(Self::generate_tick(
                    now,
                    &snapshot_ref,
                    &gateway_meta,
                    &clients,
                    &apps,
                    base_up,
                    base_down,
                    &flows,
                    &total_rx,
                    &total_tx,
                ));

                *snapshot_ref
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&snapshot);
                let _ = sender_clone.send(RealtimeEvent::Snapshot(snapshot));
            }
        });

        Arc::new(Self {
            current_snapshot,
            sender,
            _task: task,
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<RealtimeSnapshot> {
        Arc::clone(
            &self
                .current_snapshot
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<RealtimeEvent> {
        self.sender.subscribe()
    }

    pub(crate) fn load_clients_from_sqlite(conn: &rusqlite::Connection) -> Vec<DemoClientProfile> {
        let mut clients = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT d.mac, COALESCE(d.device_type_override, d.device_type, 'pc'),
                    COALESCE(d.hostname, ''),
                    (SELECT da.ip FROM device_addresses da
                     WHERE da.device_id = d.id AND da.ip_version = 4
                     ORDER BY da.last_seen DESC LIMIT 1) AS ip
             FROM devices d
             ORDER BY d.id ASC
             LIMIT 32",
        ) {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            }) {
                for row in rows.flatten() {
                    let (mac_bytes, dev_type, hostname, ip_bytes) = row;
                    let mac = if mac_bytes.len() == 6 {
                        Some(format_mac(&mac_bytes))
                    } else {
                        None
                    };
                    let Some(ip_bytes) = ip_bytes else {
                        continue;
                    };
                    let ip = format_ip(&ip_bytes);
                    let spec = DEMO_DEVICES.iter().find(|d| d.hostname == hostname);
                    let down_weight = spec.map_or(1.0, |d| d.traffic_weight);
                    let up_weight = spec.map_or(0.6, |d| d.traffic_weight * d.upload_bias * 0.45);
                    let internal_ratio = match dev_type.as_str() {
                        "nas" | "server" => 0.34,
                        "media_player" | "laptop" => 0.14,
                        _ => 0.05,
                    };
                    let tunnel_ratio = if matches!(
                        hostname.as_str(),
                        "demo-macbook-pro" | "demo-thinkpad-x1" | "demo-ubuntu-server"
                    ) {
                        0.16
                    } else {
                        0.0
                    };
                    let seed = hash_str(&ip) ^ hash_str(&hostname);
                    clients.push(DemoClientProfile {
                        ip,
                        mac,
                        device_type: dev_type,
                        up_weight,
                        down_weight,
                        internal_ratio,
                        tunnel_ratio,
                        seed,
                    });
                }
            }
        }

        if clients.is_empty() {
            for dev in DEMO_DEVICES {
                let ip = dev.ip.to_string();
                clients.push(DemoClientProfile {
                    ip: ip.clone(),
                    mac: Some(format_mac(&dev.mac)),
                    device_type: dev
                        .device_type_override
                        .unwrap_or(dev.device_type)
                        .to_owned(),
                    up_weight: dev.traffic_weight * dev.upload_bias * 0.45,
                    down_weight: dev.traffic_weight,
                    internal_ratio: if matches!(dev.device_type, "nas" | "server") {
                        0.34
                    } else {
                        0.10
                    },
                    tunnel_ratio: if dev
                        .apps
                        .iter()
                        .any(|a| *a == "wireguard" || *a == "tailscale")
                    {
                        0.16
                    } else {
                        0.0
                    },
                    seed: hash_str(&ip) ^ hash_str(dev.hostname),
                });
            }
        }

        let sum_up: f64 = clients.iter().map(|c| c.up_weight).sum::<f64>().max(1.0);
        let sum_down: f64 = clients.iter().map(|c| c.down_weight).sum::<f64>().max(1.0);
        for client in &mut clients {
            client.up_weight /= sum_up;
            client.down_weight /= sum_down;
        }
        clients
    }

    fn build_baseline(
        conn: &rusqlite::Connection,
        edition: DemoEdition,
    ) -> (
        RealtimeSnapshot,
        DemoGatewayMeta,
        Vec<DemoClientProfile>,
        Vec<DemoAppProfile>,
        u64,
        u64,
        Vec<Arc<ActiveFlowSnapshot>>,
    ) {
        let gateway_meta = conn
            .query_row(
                "SELECT agent_version, kernel_version, openwrt_version FROM gateways LIMIT 1",
                [],
                |row| {
                    Ok(DemoGatewayMeta {
                        agent_version: row
                            .get::<_, Option<String>>(0)?
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| DEMO_AGENT_VERSION.to_owned()),
                        kernel_version: row
                            .get::<_, Option<String>>(1)?
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| DEMO_KERNEL_VERSION.to_owned()),
                        openwrt_version: row
                            .get::<_, Option<String>>(2)?
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| DEMO_OPENWRT_VERSION.to_owned()),
                    })
                },
            )
            .unwrap_or_else(|_| DemoGatewayMeta {
                agent_version: DEMO_AGENT_VERSION.to_owned(),
                kernel_version: DEMO_KERNEL_VERSION.to_owned(),
                openwrt_version: DEMO_OPENWRT_VERSION.to_owned(),
            });

        let clients = Self::load_clients_from_sqlite(conn);

        let mut aggregated_apps: HashMap<String, f64> = HashMap::new();
        for app in DEMO_APPS {
            let avg = (app.bytes_per_min.0 + app.bytes_per_min.1) as f64 * 0.5;
            let (eff_app, _, _, eff_proto) = effective_app_for_edition(app, edition);
            let key = crate::query_api::effective_application_id(eff_app, eff_proto)
                .0
                .into_owned();
            *aggregated_apps.entry(key).or_insert(0.0) += avg;
        }
        let app_sum: f64 = aggregated_apps.values().sum::<f64>().max(1.0);
        let apps: Vec<DemoAppProfile> = aggregated_apps
            .into_iter()
            .map(|(id, w)| {
                let seed = hash_str(&id);
                DemoAppProfile {
                    id,
                    weight: w / app_sum,
                    seed,
                }
            })
            .collect();

        let now = unix_time_ms();
        let mut active_flows = Vec::new();
        for (idx, dev) in DEMO_DEVICES.iter().enumerate() {
            for (slot, &app_id) in dev.apps.iter().take(2).enumerate() {
                let Some(app) = find_demo_app(app_id) else {
                    continue;
                };
                let (eff_app, eff_cat, _, eff_proto) = effective_app_for_edition(app, edition);
                let display_app = crate::query_api::effective_application_id(eff_app, eff_proto)
                    .0
                    .into_owned();
                let remote_ip = app.remote_ips[idx % app.remote_ips.len()].to_string();
                let domain = app.domains[slot % app.domains.len()].to_owned();
                let scope_str: &'static str = match app.scope {
                    netqmon_protocol::v1::FlowScope::Internal => "internal",
                    netqmon_protocol::v1::FlowScope::Tunnel => "tunnel",
                    _ => "internet",
                };
                let path_str: &'static str = match app.path_type {
                    netqmon_protocol::v1::PathType::Internal => "internal",
                    netqmon_protocol::v1::PathType::Tunnel => "tunnel",
                    _ => "forwarded",
                };
                let nat_str: &'static str = match app.nat {
                    netqmon_protocol::v1::NatType::None => "none",
                    _ => "snat",
                };
                active_flows.push(Arc::new(ActiveFlowSnapshot {
                    id: Arc::from(format!("demo-live-{idx}-{slot}")),
                    client_ip: dev.ip.to_string(),
                    client_port: 41_200 + (idx as u32) * 37 + (slot as u32),
                    remote_ip,
                    remote_port: app.remote_port,
                    protocol: app.protocol,
                    lifecycle: "active",
                    application: display_app,
                    category: eff_cat.to_owned(),
                    domain: Some(domain),
                    confidence: if eff_app == "unknown" { 0.0 } else { 0.97 },
                    upload_bytes: 180_000 + (idx as u64) * 95_000,
                    download_bytes: 1_850_000 + (idx as u64) * 620_000,
                    packets: 2_100 + (idx as u64) * 480,
                    last_seen: now,
                    scope: scope_str,
                    path_type: path_str,
                    nat: nat_str,
                    source_segment: app.source_segment.to_owned(),
                    destination_segment: app.destination_segment.to_owned(),
                }));
            }
        }

        let base_up: u64 = 1_450_000;
        let base_down: u64 = 8_600_000;

        let mut history = Vec::with_capacity(MAX_HISTORY_POINTS);
        for offset in (1..=MAX_HISTORY_POINTS).rev() {
            let ts = now.saturating_sub((offset as u64) * 1_000);
            let frame = Self::calculate_snapshot_state(ts, &clients, &apps, base_up, base_down);
            history.push(ThroughputPoint {
                timestamp: ts,
                upload_bytes_per_second: frame.total.upload_bytes_per_second,
                download_bytes_per_second: frame.total.download_bytes_per_second,
            });
        }

        let initial_frame =
            Self::calculate_snapshot_state(now, &clients, &apps, base_up, base_down);
        let initial_snapshot = RealtimeSnapshot {
            generated_at: now,
            agent_batch_time: now,
            total: initial_frame.total,
            internet: initial_frame.internet,
            internal: initial_frame.internal,
            tunnel: initial_frame.tunnel,
            unknown: Throughput::default(),
            clients: initial_frame.clients,
            client_scopes: initial_frame.client_scopes,
            applications: initial_frame.applications,
            active_flows: active_flows.clone(),
            history,
            publication_history_points: 1,
            gateway_health: Some(Self::demo_gateway_health(
                now,
                &gateway_meta,
                active_flows.len() as u64,
                68_000_000_000,
                18_500_000_000,
                0,
            )),
        };

        (
            initial_snapshot,
            gateway_meta,
            clients,
            apps,
            base_up,
            base_down,
            active_flows,
        )
    }

    fn demo_gateway_health(
        now: u64,
        gateway_meta: &DemoGatewayMeta,
        tracked_flows: u64,
        rx_bytes: u64,
        tx_bytes: u64,
        delta_bytes: u64,
    ) -> GatewayHealthSnapshot {
        GatewayHealthSnapshot {
            observed_at: now,
            uptime_seconds: 14 * 86_400 + (now / 1_000) % 86_400,
            dropped_batches: 0,
            dns_dropped_events: 0,
            protocol_probe_dropped_events: 0,
            tracked_flows: tracked_flows.max(24),
            agent_version: gateway_meta.agent_version.clone(),
            kernel_version: gateway_meta.kernel_version.clone(),
            openwrt_version: gateway_meta.openwrt_version.clone(),
            hardware_flow_offload: "disabled".to_owned(),
            capture_interface: "br-lan".to_owned(),
            capture_interfaces: vec!["br-lan".to_owned(), "wg0".to_owned()],
            interface_rx_bytes: rx_bytes,
            interface_tx_bytes: tx_bytes,
            interface_rx_packets: rx_bytes / 1_150,
            interface_tx_packets: tx_bytes / 900,
            interface_delta_bytes: delta_bytes,
            interface_delta_packets: delta_bytes / 1_050,
            flow_delta_bytes: delta_bytes,
            flow_delta_packets: delta_bytes / 1_050,
            interface_counter_sanity: "ok".to_owned(),
            topology: Some(TopologySummarySnapshot {
                topology_mode: "router_gateway".to_owned(),
                agent_addresses: vec!["192.168.50.1".to_owned()],
                upstream_gateway: "198.51.100.1".to_owned(),
                segments: vec![
                    TopologySegmentSnapshot {
                        subnet: "192.168.50.0/24".to_owned(),
                        interface: "br-lan".to_owned(),
                        role: "lan".to_owned(),
                        confidence: 100,
                    },
                    TopologySegmentSnapshot {
                        subnet: "10.66.0.0/24".to_owned(),
                        interface: "wg0".to_owned(),
                        role: "tunnel".to_owned(),
                        confidence: 95,
                    },
                ],
                nat_status: "snat".to_owned(),
                attach_backend: "tcx".to_owned(),
                attach_order: "ingress_egress".to_owned(),
                ipv4_coverage: "full".to_owned(),
                ipv6_coverage: "partial".to_owned(),
                icmp_redirect: "disabled".to_owned(),
                software_flow_offload: "disabled".to_owned(),
                hardware_flow_offload: "disabled".to_owned(),
                topology_warnings: Vec::new(),
                confidence: 98,
                capture_interface: "br-lan".to_owned(),
            }),
        }
    }

    fn simulate_client_traffic(
        client: &DemoClientProfile,
        t_sec: f64,
        base_up: u64,
        base_down: u64,
    ) -> (u64, u64) {
        let s = client.seed;
        let (down_factor, up_factor) = match client.device_type.as_str() {
            "media_player" | "tv" => (
                generate_direction_factor(s ^ 0x101, t_sec, 120.0, 22.0, 6.0, 1.5, 0.5, 0.28),
                generate_direction_factor(s ^ 0x202, t_sec, 95.0, 26.0, 8.0, 0.6, 0.3, 0.25),
            ),
            "nas" | "server" => (
                generate_direction_factor(s ^ 0x303, t_sec, 140.0, 34.0, 9.0, 1.8, 0.6, 0.24),
                generate_direction_factor(s ^ 0x404, t_sec, 110.0, 26.0, 7.0, 2.2, 0.8, 0.36),
            ),
            "gaming_console" => (
                generate_direction_factor(s ^ 0x505, t_sec, 90.0, 18.0, 5.0, 2.4, 0.9, 0.22),
                generate_direction_factor(s ^ 0x606, t_sec, 70.0, 20.0, 6.0, 0.9, 0.4, 0.26),
            ),
            "iot" | "smart_speaker" => (
                generate_direction_factor(s ^ 0x707, t_sec, 100.0, 30.0, 10.0, 0.5, 0.25, 0.35),
                generate_direction_factor(s ^ 0x808, t_sec, 85.0, 24.0, 8.0, 1.1, 0.45, 0.40),
            ),
            _ => (
                generate_direction_factor(s ^ 0x909, t_sec, 105.0, 22.0, 6.0, 1.9, 0.75, 0.25),
                generate_direction_factor(s ^ 0xA0A, t_sec, 88.0, 20.0, 5.5, 1.4, 0.60, 0.22),
            ),
        };

        let down_bps = ((base_down as f64) * client.down_weight * down_factor).round() as u64;
        let up_bps = ((base_up as f64) * client.up_weight * up_factor).round() as u64;
        (up_bps, down_bps)
    }

    fn calculate_snapshot_state(
        ts_ms: u64,
        clients: &[DemoClientProfile],
        apps: &[DemoAppProfile],
        base_up: u64,
        base_down: u64,
    ) -> DemoTrafficFrame {
        let t_sec = (ts_ms as f64) / 1_000.0;
        let global_wave = 0.78 + 0.44 * smooth_noise(0xDEAD_BEEF_1234_5678, t_sec, 240.0);

        let mut total = Throughput::default();
        let mut internet = Throughput::default();
        let mut internal = Throughput::default();
        let mut tunnel = Throughput::default();
        let mut client_map = HashMap::with_capacity(clients.len() * 2);
        let mut client_scopes = HashMap::with_capacity(clients.len() * 2);

        for client in clients {
            let (raw_up, raw_down) =
                Self::simulate_client_traffic(client, t_sec, base_up, base_down);
            let up = ((raw_up as f64) * global_wave).round() as u64;
            let down = ((raw_down as f64) * global_wave).round() as u64;

            let int_up = ((up as f64) * client.internal_ratio).round() as u64;
            let int_down = ((down as f64) * client.internal_ratio).round() as u64;
            let tun_up = ((up as f64) * client.tunnel_ratio).round() as u64;
            let tun_down = ((down as f64) * client.tunnel_ratio).round() as u64;
            let inet_up = up.saturating_sub(int_up).saturating_sub(tun_up);
            let inet_down = down.saturating_sub(int_down).saturating_sub(tun_down);

            total.upload_bytes_per_second = total.upload_bytes_per_second.saturating_add(up);
            total.download_bytes_per_second = total.download_bytes_per_second.saturating_add(down);
            internet.upload_bytes_per_second =
                internet.upload_bytes_per_second.saturating_add(inet_up);
            internet.download_bytes_per_second =
                internet.download_bytes_per_second.saturating_add(inet_down);
            internal.upload_bytes_per_second =
                internal.upload_bytes_per_second.saturating_add(int_up);
            internal.download_bytes_per_second =
                internal.download_bytes_per_second.saturating_add(int_down);
            tunnel.upload_bytes_per_second = tunnel.upload_bytes_per_second.saturating_add(tun_up);
            tunnel.download_bytes_per_second =
                tunnel.download_bytes_per_second.saturating_add(tun_down);

            let tp = Throughput {
                upload_bytes_per_second: up,
                download_bytes_per_second: down,
            };
            let scoped = ScopedThroughput {
                internet: Throughput {
                    upload_bytes_per_second: inet_up,
                    download_bytes_per_second: inet_down,
                },
                internal: Throughput {
                    upload_bytes_per_second: int_up,
                    download_bytes_per_second: int_down,
                },
                tunnel: Throughput {
                    upload_bytes_per_second: tun_up,
                    download_bytes_per_second: tun_down,
                },
                unknown: Throughput::default(),
            };
            client_map.insert(client.ip.clone(), tp.clone());
            client_scopes.insert(client.ip.clone(), scoped.clone());
            if let Some(mac) = &client.mac {
                client_map.insert(mac.clone(), tp);
                client_scopes.insert(mac.clone(), scoped);
            }
        }

        let mut applications = HashMap::with_capacity(apps.len());
        let mut weights = Vec::with_capacity(apps.len());
        let mut weight_sum = 0.0;
        for app in apps {
            let factor = 0.35 + 1.30 * smooth_noise(app.seed, t_sec, 45.0);
            let w = app.weight * factor;
            weight_sum += w;
            weights.push(w);
        }
        let norm = weight_sum.max(1e-6);
        for (app, w) in apps.iter().zip(weights) {
            let ratio = w / norm;
            applications.insert(
                app.id.clone(),
                Throughput {
                    upload_bytes_per_second: ((total.upload_bytes_per_second as f64) * ratio)
                        .round() as u64,
                    download_bytes_per_second: ((total.download_bytes_per_second as f64) * ratio)
                        .round() as u64,
                },
            );
        }

        DemoTrafficFrame {
            total,
            internet,
            internal,
            tunnel,
            clients: client_map,
            client_scopes,
            applications,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn generate_tick(
        now: u64,
        snapshot_ref: &Arc<RwLock<Arc<RealtimeSnapshot>>>,
        gateway_meta: &DemoGatewayMeta,
        clients: &[DemoClientProfile],
        apps: &[DemoAppProfile],
        base_up: u64,
        base_down: u64,
        base_flows: &[Arc<ActiveFlowSnapshot>],
        total_rx: &AtomicU64,
        total_tx: &AtomicU64,
    ) -> RealtimeSnapshot {
        let frame = Self::calculate_snapshot_state(now, clients, apps, base_up, base_down);
        let rx = total_rx.fetch_add(frame.total.download_bytes_per_second, Ordering::Relaxed)
            + frame.total.download_bytes_per_second;
        let tx = total_tx.fetch_add(frame.total.upload_bytes_per_second, Ordering::Relaxed)
            + frame.total.upload_bytes_per_second;
        let delta_bytes = frame
            .total
            .download_bytes_per_second
            .saturating_add(frame.total.upload_bytes_per_second);

        let mut history = {
            let prev = snapshot_ref
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            prev.history.clone()
        };
        history.push(ThroughputPoint {
            timestamp: now,
            upload_bytes_per_second: frame.total.upload_bytes_per_second,
            download_bytes_per_second: frame.total.download_bytes_per_second,
        });
        if history.len() > MAX_HISTORY_POINTS {
            let excess = history.len() - MAX_HISTORY_POINTS;
            history.drain(..excess);
        }

        let tick_sec = now / 1_000;
        let active_flows: Vec<Arc<ActiveFlowSnapshot>> = base_flows
            .iter()
            .enumerate()
            .map(|(i, flow)| {
                let mut updated = (**flow).clone();
                let inc_down = 28_000 + (hash64(tick_sec ^ (i as u64)) % 140_000);
                let inc_up = 4_500 + (hash64(tick_sec.wrapping_add(i as u64 * 17)) % 35_000);
                updated.download_bytes = updated.download_bytes.saturating_add(inc_down);
                updated.upload_bytes = updated.upload_bytes.saturating_add(inc_up);
                updated.packets = updated
                    .packets
                    .saturating_add(((inc_down + inc_up) / 1_150).max(2));
                updated.last_seen = now;
                Arc::new(updated)
            })
            .collect();

        RealtimeSnapshot {
            generated_at: now,
            agent_batch_time: now,
            total: frame.total,
            internet: frame.internet,
            internal: frame.internal,
            tunnel: frame.tunnel,
            unknown: Throughput::default(),
            clients: frame.clients,
            client_scopes: frame.client_scopes,
            applications: frame.applications,
            active_flows: active_flows.clone(),
            history,
            publication_history_points: 1,
            gateway_health: Some(Self::demo_gateway_health(
                now,
                gateway_meta,
                active_flows.len() as u64,
                rx,
                tx,
                delta_bytes,
            )),
        }
    }
}

pub(crate) fn metadata(kind: EntityKind, id: &str) -> Option<EntityMetadata> {
    let (name, icon_domain, fallback_domains, local_fallback) = match (kind, id) {
        // Applications
        (EntityKind::Application, "youtube") => (
            "YouTube",
            Some("youtube.com"),
            vec!["googlevideo.com"],
            Some("youtube"),
        ),
        (EntityKind::Application, "netflix") => (
            "Netflix",
            Some("netflix.com"),
            vec!["nflxvideo.net"],
            Some("netflix"),
        ),
        (EntityKind::Application, "bilibili") => (
            "Bilibili",
            Some("bilibili.com"),
            vec!["bilivideo.com"],
            Some("bilibili"),
        ),
        (EntityKind::Application, "github") => (
            "GitHub",
            Some("github.com"),
            vec!["githubassets.com"],
            Some("github"),
        ),
        (EntityKind::Application, "openai") => (
            "OpenAI",
            Some("openai.com"),
            vec!["chatgpt.com"],
            Some("openai"),
        ),
        (EntityKind::Application, "steam") => (
            "Steam",
            Some("steampowered.com"),
            vec!["steamcommunity.com"],
            Some("steam"),
        ),
        (EntityKind::Application, "playstation-network" | "playstation") => (
            "PlayStation Network",
            Some("playstation.com"),
            vec!["playstation.net"],
            Some("playstation"),
        ),
        (EntityKind::Application, "nintendo-eshop" | "nintendo") => (
            "Nintendo eShop",
            Some("nintendo.com"),
            vec!["nintendo.net"],
            None,
        ),
        (EntityKind::Application, "spotify") => {
            ("Spotify", Some("spotify.com"), vec![], Some("spotify"))
        }
        (EntityKind::Application, "apple-music") => (
            "Apple Music",
            Some("music.apple.com"),
            vec!["apple.com"],
            Some("applemusic"),
        ),
        (EntityKind::Application, "icloud") => (
            "Apple iCloud",
            Some("icloud.com"),
            vec!["apple.com"],
            Some("icloud"),
        ),
        (EntityKind::Application, "slack") => ("Slack", Some("slack.com"), vec![], Some("slack")),
        (EntityKind::Application, "discord") => (
            "Discord",
            Some("discord.com"),
            vec!["discord.gg"],
            Some("discord"),
        ),
        (EntityKind::Application, "wechat") => (
            "WeChat",
            Some("weixin.qq.com"),
            vec!["qq.com"],
            Some("wechat"),
        ),
        (EntityKind::Application, "telegram") => {
            ("Telegram", Some("telegram.org"), vec![], Some("telegram"))
        }
        (EntityKind::Application, "reddit") => (
            "Reddit",
            Some("reddit.com"),
            vec!["redd.it"],
            Some("reddit"),
        ),
        (EntityKind::Application, "microsoft-365" | "microsoft") => (
            "Microsoft 365",
            Some("office.com"),
            vec!["microsoft.com"],
            Some("microsoft"),
        ),
        (EntityKind::Application, "notion") => {
            ("Notion", Some("notion.so"), vec![], Some("notion"))
        }
        (EntityKind::Application, "amazon-prime-video" | "primevideo") => (
            "Prime Video",
            Some("primevideo.com"),
            vec!["amazon.com"],
            Some("primevideo"),
        ),
        (EntityKind::Application, "docker-hub" | "docker") => (
            "Docker Hub",
            Some("docker.com"),
            vec!["docker.io"],
            Some("docker"),
        ),
        (EntityKind::Application, "wikipedia") => (
            "Wikipedia",
            Some("wikipedia.org"),
            vec![],
            Some("wikipedia"),
        ),
        (EntityKind::Application, "cloudflare-dns" | "cloudflare") => (
            "Cloudflare",
            Some("cloudflare.com"),
            vec!["1.1.1.1"],
            Some("cloudflare"),
        ),
        (EntityKind::Application, "google-dns" | "google") => (
            "Google",
            Some("google.com"),
            vec!["dns.google"],
            Some("google"),
        ),
        (EntityKind::Application, "ntp") => (
            "NTP Service",
            Some("cloudflare.com"),
            vec!["pool.ntp.org"],
            None,
        ),
        (EntityKind::Application, "twitch") => {
            ("Twitch", Some("twitch.tv"), vec![], Some("twitch"))
        }
        (EntityKind::Application, "aqara-cloud" | "aqara") => {
            ("Aqara IoT", Some("aqara.com"), vec![], None)
        }
        (EntityKind::Application, "cloudflare-backup") => (
            "Cloudflare R2",
            Some("cloudflare.com"),
            vec![],
            Some("cloudflare"),
        ),
        (EntityKind::Application, "nas-smb") => ("LAN File Sharing", None, vec![], None),
        (EntityKind::Application, "ssh-lan") => ("LAN SSH", None, vec![], None),
        (EntityKind::Application, "plex") => {
            ("Plex Media Server", Some("plex.tv"), vec![], Some("plex"))
        }
        (EntityKind::Application, "synology-dsm" | "synology") => (
            "Synology DSM",
            Some("synology.com"),
            vec![],
            Some("synology"),
        ),
        (EntityKind::Application, "wireguard") => (
            "WireGuard VPN",
            Some("wireguard.com"),
            vec![],
            Some("wireguard"),
        ),
        (EntityKind::Application, "tailscale") => (
            "Tailscale",
            Some("tailscale.com"),
            vec![],
            Some("tailscale"),
        ),
        (EntityKind::Application, "bittorrent") => ("BitTorrent", None, vec![], None),
        (EntityKind::Application, "speedtest") => (
            "Speedtest",
            Some("speedtest.net"),
            vec![],
            Some("speedtest"),
        ),
        (EntityKind::Application, "xiaohongshu") => {
            ("Xiaohongshu", None, vec![], Some("xiaohongshu"))
        }
        (EntityKind::Application, "tiktok") => {
            ("TikTok", Some("tiktok.com"), vec![], Some("tiktok"))
        }
        (EntityKind::Application, "twitter" | "x") => {
            ("X", Some("x.com"), vec!["twitter.com"], Some("x"))
        }
        (EntityKind::Application, "facebook") => {
            ("Facebook", Some("facebook.com"), vec![], Some("facebook"))
        }
        (EntityKind::Application, "instagram") => (
            "Instagram",
            Some("instagram.com"),
            vec![],
            Some("instagram"),
        ),
        (EntityKind::Application, "zoom") => ("Zoom", Some("zoom.us"), vec![], Some("zoom")),
        (EntityKind::Application, "whatsapp") => {
            ("WhatsApp", Some("whatsapp.com"), vec![], Some("whatsapp"))
        }

        // Organizations
        (EntityKind::Organization, "google") => {
            ("Google", Some("google.com"), vec![], Some("google"))
        }
        (EntityKind::Organization, "apple") => ("Apple", Some("apple.com"), vec![], Some("apple")),
        (EntityKind::Organization, "microsoft") => (
            "Microsoft",
            Some("microsoft.com"),
            vec![],
            Some("microsoft"),
        ),
        (EntityKind::Organization, "amazon") => {
            ("Amazon", Some("amazon.com"), vec![], Some("amazon"))
        }
        (EntityKind::Organization, "meta") => ("Meta", Some("meta.com"), vec![], Some("meta")),
        (EntityKind::Organization, "netflix") => {
            ("Netflix", Some("netflix.com"), vec![], Some("netflix"))
        }
        (EntityKind::Organization, "bilibili") => {
            ("Bilibili", Some("bilibili.com"), vec![], Some("bilibili"))
        }
        (EntityKind::Organization, "github") => {
            ("GitHub", Some("github.com"), vec![], Some("github"))
        }
        (EntityKind::Organization, "openai") => {
            ("OpenAI", Some("openai.com"), vec![], Some("openai"))
        }
        (EntityKind::Organization, "valve") => {
            ("Valve", Some("valvesoftware.com"), vec![], Some("valve"))
        }
        (EntityKind::Organization, "sony") => ("Sony", Some("sony.com"), vec![], Some("sony")),
        (EntityKind::Organization, "nintendo") => ("Nintendo", Some("nintendo.com"), vec![], None),
        (EntityKind::Organization, "spotify") => {
            ("Spotify", Some("spotify.com"), vec![], Some("spotify"))
        }
        (EntityKind::Organization, "salesforce") => (
            "Salesforce",
            Some("salesforce.com"),
            vec![],
            Some("salesforce"),
        ),
        (EntityKind::Organization, "discord") => {
            ("Discord", Some("discord.com"), vec![], Some("discord"))
        }
        (EntityKind::Organization, "tencent") => ("Tencent", Some("tencent.com"), vec![], None),
        (EntityKind::Organization, "telegram") => {
            ("Telegram", Some("telegram.org"), vec![], Some("telegram"))
        }
        (EntityKind::Organization, "reddit") => {
            ("Reddit", Some("reddit.com"), vec![], Some("reddit"))
        }
        (EntityKind::Organization, "notion") => {
            ("Notion Labs", Some("notion.so"), vec![], Some("notion"))
        }
        (EntityKind::Organization, "docker") => {
            ("Docker", Some("docker.com"), vec![], Some("docker"))
        }
        (EntityKind::Organization, "wikimedia") => (
            "Wikimedia",
            Some("wikimedia.org"),
            vec![],
            Some("wikipedia"),
        ),
        (EntityKind::Organization, "cloudflare") => (
            "Cloudflare",
            Some("cloudflare.com"),
            vec![],
            Some("cloudflare"),
        ),
        (EntityKind::Organization, "synology") => {
            ("Synology", Some("synology.com"), vec![], Some("synology"))
        }
        (EntityKind::Organization, "lumi") => ("Lumi / Aqara", Some("aqara.com"), vec![], None),
        (EntityKind::Organization, "xingyin") => ("Xingyin", Some("xiaohongshu.com"), vec![], None),
        (EntityKind::Organization, "zoom") => ("Zoom", Some("zoom.us"), vec![], Some("zoom")),
        (EntityKind::Organization, "tailscale") => (
            "Tailscale",
            Some("tailscale.com"),
            vec![],
            Some("tailscale"),
        ),
        _ => return None,
    };
    Some(EntityMetadata {
        id: id.to_owned(),
        name: name.to_owned(),
        icon: IconMetadata {
            domain: icon_domain.map(str::to_owned),
            fallback_domains: fallback_domains.into_iter().map(str::to_owned).collect(),
            local_fallback: local_fallback.map(str::to_owned),
        },
        organization_id: if matches!(kind, EntityKind::Application) {
            fallback_application_org_id(id)
        } else {
            None
        },
    })
}

fn fallback_application_org_id(id: &str) -> Option<String> {
    let org = match id {
        "youtube" | "google-dns" => "google",
        "netflix" => "netflix",
        "bilibili" => "bilibili",
        "github" => "github",
        "openai" => "openai",
        "steam" => "valve",
        "playstation-network" => "sony",
        "nintendo-eshop" => "nintendo",
        "spotify" => "spotify",
        "apple-music" | "icloud" => "apple",
        "slack" => "salesforce",
        "discord" => "discord",
        "wechat" => "tencent",
        "telegram" => "telegram",
        "reddit" => "reddit",
        "microsoft-365" => "microsoft",
        "notion" => "notion",
        "amazon-prime-video" | "twitch" => "amazon",
        "docker-hub" => "docker",
        "wikipedia" => "wikimedia",
        "cloudflare-dns" | "cloudflare-backup" => "cloudflare",
        "synology-dsm" | "nas-smb" => "synology",
        "aqara-cloud" => "lumi",
        "xiaohongshu" => "xingyin",
        "zoom" => "zoom",
        "tailscale" => "tailscale",
        _ => return None,
    };
    Some(org.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netqmon_geo::GeoProvider;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn demo_mode_value_parsing() {
        assert!(is_demo_mode_val("true"));
        assert!(is_demo_mode_val("TRUE"));
        assert!(is_demo_mode_val("1"));
        assert!(is_demo_mode_val(" true "));
        assert!(!is_demo_mode_val("false"));
        assert!(!is_demo_mode_val("0"));
        assert!(!is_demo_mode_val(""));
    }

    #[test]
    fn demo_geo_provider_covers_all_public_demo_ips() {
        let provider = geo::DemoGeoProvider::new();
        assert!(provider.is_enabled());
        for app in DEMO_APPS {
            if app.scope == netqmon_protocol::v1::FlowScope::Internal {
                continue;
            }
            for &ip in app.remote_ips {
                let record = provider
                    .lookup_with_lang(IpAddr::V4(ip), Some("zh-CN"))
                    .expect("lookup succeeds")
                    .unwrap_or_else(|| {
                        panic!("missing demo geo entry for {} ({})", ip, app.app_id)
                    });
                assert!(record.country_code.is_some());
                assert!(record.latitude.is_some());
                assert!(record.longitude.is_some());
            }
        }
        assert!(
            provider
                .lookup(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 15)))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn demo_devices_use_strictly_synthetic_local_unicast_identities() {
        for dev in DEMO_DEVICES {
            // Locally administered (bit 1 = 1) and unicast (bit 0 = 0).
            assert_eq!(
                dev.mac[0] & 0x03,
                0x02,
                "invalid synthetic MAC for {}",
                dev.hostname
            );
            let octets = dev.ip.octets();
            assert_eq!(octets[0], 192);
            assert_eq!(octets[1], 168);
            assert_eq!(octets[2], 50);
            assert!(octets[3] >= 10);
        }
    }

    #[test]
    fn demo_realtime_simulation_includes_all_scopes() {
        let clients: Vec<DemoClientProfile> = DEMO_DEVICES
            .iter()
            .map(|dev| DemoClientProfile {
                ip: dev.ip.to_string(),
                mac: Some(format_mac(&dev.mac)),
                device_type: dev.device_type.to_owned(),
                up_weight: 1.0 / DEMO_DEVICES.len() as f64,
                down_weight: 1.0 / DEMO_DEVICES.len() as f64,
                internal_ratio: 0.15,
                tunnel_ratio: 0.10,
                seed: hash_str(dev.hostname),
            })
            .collect();
        let apps: Vec<DemoAppProfile> = DEMO_APPS
            .iter()
            .map(|a| DemoAppProfile {
                id: a.app_id.to_owned(),
                weight: 1.0 / DEMO_APPS.len() as f64,
                seed: hash_str(a.app_id),
            })
            .collect();

        let frame = DemoRealtimeProvider::calculate_snapshot_state(
            1_750_000_000_000,
            &clients,
            &apps,
            1_400_000,
            8_000_000,
        );
        assert!(frame.total.download_bytes_per_second > 0);
        assert!(frame.internet.download_bytes_per_second > 0);
        assert!(frame.internal.download_bytes_per_second > 0);
        assert!(frame.tunnel.download_bytes_per_second > 0);
        assert_eq!(
            frame.internet.download_bytes_per_second
                + frame.internal.download_bytes_per_second
                + frame.tunnel.download_bytes_per_second,
            frame.total.download_bytes_per_second
        );
    }

    #[tokio::test]
    async fn demo_seed_and_ui_read_only_boundary_work_end_to_end() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Method, Request, header};
        use tower::ServiceExt;

        let probe_root = std::path::PathBuf::from("target/probe-data");
        let _ = std::fs::remove_dir_all(&probe_root);
        std::fs::create_dir_all(&probe_root).unwrap();
        let root = std::fs::canonicalize(&probe_root).unwrap();
        let dir = tempfile::TempDir::new_in(&root).unwrap();
        let db_path = root.join("demo.db");
        let traffic_dir = root.join("traffic");
        let dist_dir = root.join("ui");
        std::fs::create_dir_all(&dist_dir).unwrap();
        std::fs::write(dist_dir.join("index.html"), "<!doctype html><html></html>").unwrap();

        let sqlite = netqmon_storage::SqliteStorage::open_control_plane(&db_path).unwrap();
        let mut pro_state = CollectorState::with_geo_provider(
            "demo-token",
            netqmon_storage::Storage::sqlite(sqlite),
            crate::classifier::ClassifierHandle::for_demo(),
            Arc::new(geo::DemoGeoProvider::new()),
            dir.path().join("geo"),
            crate::device_identification::DeviceIdentifier::load(std::path::Path::new(
                "/disabled/mac.json",
            )),
            crate::icons::IconCacheConfig::default(),
            Arc::new(crate::policy::PolicyService::open_in_memory().unwrap()),
            false,
        )
        .unwrap()
        .with_traffic_store(&traffic_dir)
        .unwrap();

        let comm_db_path = root.join("demo-community.db");
        let comm_traffic_dir = root.join("traffic-community");
        let comm_sqlite =
            netqmon_storage::SqliteStorage::open_control_plane(&comm_db_path).unwrap();
        let mut comm_state = CollectorState::with_geo_provider(
            "demo-token",
            netqmon_storage::Storage::sqlite(comm_sqlite),
            crate::classifier::ClassifierHandle::for_demo(),
            Arc::new(geo::DemoGeoProvider::new()),
            dir.path().join("geo"),
            crate::device_identification::DeviceIdentifier::load(std::path::Path::new(
                "/disabled/mac.json",
            )),
            crate::icons::IconCacheConfig::default(),
            Arc::new(crate::policy::PolicyService::open_in_memory().unwrap()),
            false,
        )
        .unwrap()
        .with_traffic_store(&comm_traffic_dir)
        .unwrap();

        let now = unix_time_ms();
        let next_seq =
            seed::seed_demo_storage(&pro_state, now, DemoEdition::Pro).expect("seed pro");
        assert!(next_seq > 10);
        let _ = seed::seed_demo_storage(&comm_state, now, DemoEdition::Community)
            .expect("seed community");

        let comparison = seed::compute_comparison_summary(&pro_state, &comm_state, now);
        assert!(
            comparison.pro_recognized_pct > comparison.community_recognized_pct + 20,
            "expected clear Pro vs Community recognition gap, got {comparison:?}"
        );
        assert!(comparison.pro_app_count > comparison.community_app_count);

        // Verify sensitive tables are empty and 12 devices exist.
        {
            let inner = pro_state.lock();
            let conn = inner.storage.connection();
            for table in ["users", "auth_sessions", "settings"] {
                let count: i64 = conn
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 0, "{table} must be empty in demo mode");
            }
            let device_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))
                .unwrap();
            assert_eq!(device_count, DEMO_DEVICES.len() as i64);
        }

        // Verify live 1-minute incremental ingestion + the production maintenance
        // path (retention + archive compaction) works for both editions.
        seed::ingest_demo_minute(&pro_state, next_seq, now + 60_000, DemoEdition::Pro)
            .expect("ingest pro minute");
        seed::ingest_demo_minute(&comm_state, next_seq, now + 60_000, DemoEdition::Community)
            .expect("ingest community minute");
        pro_state
            .run_maintenance_at(false, now + 60_000)
            .expect("pro demo maintenance");
        comm_state
            .run_maintenance_at(false, now + 60_000)
            .expect("community demo maintenance");
        // Maintenance must keep the cold Parquet archives compact; an unmaintained
        // minute-per-part archive exceeds the query part budget within a day.
        {
            let traffic = pro_state.traffic_queries.clone().expect("traffic store");
            let queries = traffic.lock().expect("traffic lock");
            let stats = queries.backend.memory_stats().expect("memory stats");
            assert!(
                stats.5 < 1024 && stats.6 < 1024 && stats.7 < 1024,
                "demo Parquet parts must stay below the query budget: {stats:?}"
            );
        }

        pro_state.demo_provider = Some(DemoRealtimeProvider::start_for_edition(
            &pro_state,
            DemoEdition::Pro,
        ));
        comm_state.demo_provider = Some(DemoRealtimeProvider::start_for_edition(
            &comm_state,
            DemoEdition::Community,
        ));
        policies::initialize(&pro_state).expect("initialize pro demo policies");
        policies::initialize(&comm_state).expect("initialize community demo policies");
        behaviors::install(&mut pro_state).expect("install pro demo behaviors");
        behaviors::install(&mut comm_state).expect("install community demo behaviors");

        let pro_internal = crate::http_ingest::internal_router(pro_state.clone());
        let comm_internal = crate::http_ingest::internal_router(comm_state);
        let app = crate::ui::listener::router_for_demo(
            &dist_dir,
            pro_state.clone(),
            Arc::from("0".repeat(64)),
            pro_internal,
            comm_internal,
            comparison,
        );

        // 1. /api/auth/me works anonymously and reports demo_mode: true, default edition "pro"
        let resp = app
            .clone()
            .oneshot(Request::get("/api/auth/me").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let me: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(me["demo_mode"], json!(true));
        assert_eq!(me["demo_edition"], json!("pro"));
        assert_eq!(me["user"]["username"], json!("Demo"));
        assert!(me["demo_comparison"]["pro_recognized_pct"].is_number());

        // 1b. Cookie switches /api/auth/me and /api/overview cleanly to community edition
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/auth/me")
                    .header(header::COOKIE, "netqmon_demo_edition=community")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let me_comm: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(me_comm["demo_edition"], json!("community"));

        // 2. /api/overview returns identical 24h bytes across Pro and Community,
        //    while Pro recognizes more applications.
        let resp = app
            .clone()
            .oneshot(Request::get("/api/overview").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let overview_pro: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(overview_pro["data"]["gateway_status"], json!("online"));
        assert_eq!(
            overview_pro["data"]["device_count"],
            json!(DEMO_DEVICES.len())
        );

        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/overview")
                    .header(header::COOKIE, "netqmon_demo_edition=community")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let overview_comm: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(
            overview_pro["data"]["last_24_hours"],
            overview_comm["data"]["last_24_hours"]
        );
        assert!(
            overview_pro["data"]["application_count"].as_i64().unwrap()
                > overview_comm["data"]["application_count"].as_i64().unwrap()
        );

        // 2b. Community edition triggers real unknown_ratio_high warning in /api/insights
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/insights")
                    .header(header::COOKIE, "netqmon_demo_edition=community")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let insights_comm: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        let comm_items = insights_comm["data"].as_array().unwrap();
        assert!(
            comm_items.iter().any(|item| {
                item["code"] == "classification.unknown_ratio_high" && item["severity"] == "warning"
            }),
            "community edition should trigger unknown_ratio_high warning: {comm_items:?}"
        );

        // 3. /api/destinations returns offline GeoIP coordinates
        let dest_uri = format!(
            "/api/destinations?from={}&to={}",
            now.saturating_sub(86_400_000),
            now + 60_000
        );
        let resp = app
            .clone()
            .oneshot(Request::get(&dest_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let dest: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        let items = dest["data"].as_array().unwrap();
        assert!(!items.is_empty());
        assert!(items.iter().any(|item| item["latitude"].is_number()));

        // 3b. /api/overview/status exposes the synthetic gateway WAN location and
        //     confirmed session-detail storage health instead of a warning.
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/overview/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let status: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        let gateway = &status["data"]["gateway"];
        assert_eq!(
            gateway["public_address"],
            json!(seed::DEMO_GATEWAY_PUBLIC_ADDRESS)
        );
        assert!(gateway["latitude"].is_number());
        assert!(gateway["longitude"].is_number());
        assert_eq!(
            status["data"]["storage"]["session_archive"]["detail_loss"]["known"],
            json!(true)
        );
        assert_eq!(
            status["data"]["storage"]["warning"],
            serde_json::Value::Null
        );

        // 3c. Behavior surfaces are ready and resolve to seeded clients.
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/insights/behaviors")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let summary: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(summary["data"]["availability_state"], json!("ready"));
        assert_eq!(summary["data"]["coverage"]["complete"], json!(true));
        assert!(summary["data"]["active_count"].as_u64().unwrap() >= 3);
        assert!(
            summary["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["client"]["id"].is_number()),
            "demo behaviors must resolve to seeded clients: {summary:?}"
        );

        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/clients/1/behavior-history?window=7d")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let history: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(history["data"]["availability_state"], json!("ready"));
        assert!(
            !history["data"]["items"].as_array().unwrap().is_empty(),
            "demo behavior history must include seeded episodes: {history:?}"
        );

        // 4. /api/system/releases stays offline
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/system/releases")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rel: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(rel["data"]["releases"], json!([]));

        // 5. /api/settings/* returns 404
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/settings/diagnostics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // 6. All mutating methods return 403 demo_read_only
        for (method, path) in [
            (Method::POST, "/api/overview"),
            (Method::POST, "/api/policies"),
            (Method::PUT, "/api/policies"),
            (Method::PATCH, "/api/policies/example/enabled"),
            (Method::DELETE, "/api/policies/example"),
            (
                Method::POST,
                "/api/policies/republish?gateway_id=demo-gateway",
            ),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header(header::HOST, "127.0.0.1:3000")
                        .header(header::ORIGIN, "http://127.0.0.1:3000")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from("{}"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path {path}");
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap())
                    .unwrap();
            assert_eq!(body["error"]["code"], json!("demo_read_only"));
        }

        // 7. Same-origin policy preview succeeds; cross-origin preview is rejected with 403.
        let resp = app
            .clone()
            .oneshot(
                Request::get("/api/policies?gateway_id=demo-gateway")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let pol: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(pol["data"]["total"], json!(5));
        assert_eq!(pol["data"]["capabilities"]["status"], json!("demo"));
        assert_eq!(
            pol["data"]["capabilities"]["client_total_limit"],
            json!("demo")
        );
        let yt_client = pol["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["spec"]["selectors"]["applications"] == json!(["youtube"]))
            .unwrap()["spec"]["selectors"]["clients"][0]
            .as_str()
            .unwrap()
            .to_owned();
        let preview_body = json!({
            "gateway_id": "demo-gateway",
            "client_mac": yt_client,
            "application_id": "youtube",
            "category_id": "streaming",
            "application_confidence": 0.99,
            "scope": "internet",
            "at_ms": now,
        })
        .to_string();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/policies/preview")
                    .header(header::HOST, "127.0.0.1:3000")
                    .header(header::ORIGIN, "https://untrusted.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(preview_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/policies/preview")
                    .header(header::HOST, "127.0.0.1:3000")
                    .header(header::ORIGIN, "http://127.0.0.1:3000")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(preview_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let preview_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(
            preview_json["data"]["selected_block_verdict"],
            json!("block")
        );
    }
}
