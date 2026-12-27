use std::time::Duration;

use netqmon_protocol::quality as protocol;
use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, DnsQualityWindow, InterfaceWindow, QualityBatch, QualityConfigAck,
    QualityCoverage, QualityHealth, QualityMetrics, QualityObservation, QualitySettings,
    QualityTarget, TcpQualityWindow,
};
use prost::Message;
use rusqlite::params;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::demo::seed::{DEMO_DEVICES, DEMO_GATEWAY_ID};
use crate::demo::{DemoEdition, hash_str, hash64, smooth_noise};
use crate::{CollectorState, unix_time_ms};

const DEMO_QUALITY_STREAM: &str = "demo-quality-stream";
const DEMO_QUALITY_BOOT: &str = "demo-boot-1";
const DEMO_PRO_GRANT_ID: &str = "demo-pro-grant";

const DEMO_UPLOAD_BPS: u64 = 100_000_000; // 100 Mbps
const DEMO_DOWNLOAD_BPS: u64 = 1_000_000_000; // 1 Gbps

struct DemoQualityApp {
    id: &'static str,
    base_rtt_us: u64,
    jitter_us: u64,
    retrans_ppm: u64, // retransmitted per 10_000 segments
}

const DEMO_QUALITY_APPS: &[DemoQualityApp] = &[
    DemoQualityApp {
        id: "youtube",
        base_rtt_us: 22_000,
        jitter_us: 3_200,
        retrans_ppm: 28,
    },
    DemoQualityApp {
        id: "netflix",
        base_rtt_us: 26_000,
        jitter_us: 4_100,
        retrans_ppm: 35,
    },
    DemoQualityApp {
        id: "github",
        base_rtt_us: 31_000,
        jitter_us: 4_800,
        retrans_ppm: 18,
    },
    DemoQualityApp {
        id: "discord",
        base_rtt_us: 28_000,
        jitter_us: 5_400,
        retrans_ppm: 42,
    },
    DemoQualityApp {
        id: "steam",
        base_rtt_us: 34_000,
        jitter_us: 6_200,
        retrans_ppm: 64,
    },
    DemoQualityApp {
        id: "zoom",
        base_rtt_us: 24_000,
        jitter_us: 3_800,
        retrans_ppm: 22,
    },
    DemoQualityApp {
        id: "chatgpt",
        base_rtt_us: 38_000,
        jitter_us: 5_100,
        retrans_ppm: 19,
    },
    DemoQualityApp {
        id: "icloud",
        base_rtt_us: 29_000,
        jitter_us: 4_400,
        retrans_ppm: 31,
    },
    DemoQualityApp {
        id: "twitch",
        base_rtt_us: 33_000,
        jitter_us: 5_900,
        retrans_ppm: 52,
    },
    DemoQualityApp {
        id: "spotify",
        base_rtt_us: 19_000,
        jitter_us: 2_600,
        retrans_ppm: 14,
    },
];

fn demo_targets() -> Vec<QualityTarget> {
    vec![
        QualityTarget {
            id: "cloudflare-dns".to_owned(),
            label: "Cloudflare DNS".to_owned(),
            host: "1.1.1.1".to_owned(),
            family: "ipv4".to_owned(),
            method: "icmp".to_owned(),
            port: 0,
            path: "wan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 2000,
            enabled: true,
            confirmed: true,
        },
        QualityTarget {
            id: "google-dns".to_owned(),
            label: "Google DNS".to_owned(),
            host: "8.8.8.8".to_owned(),
            family: "ipv4".to_owned(),
            method: "dns".to_owned(),
            port: 53,
            path: "wan".to_owned(),
            interval_seconds: 30,
            timeout_ms: 2000,
            enabled: true,
            confirmed: true,
        },
        QualityTarget {
            id: "public-https".to_owned(),
            label: "Cloudflare HTTPS".to_owned(),
            host: "cloudflare.com".to_owned(),
            family: "ipv4".to_owned(),
            method: "https".to_owned(),
            port: 443,
            path: "wan".to_owned(),
            interval_seconds: 30,
            timeout_ms: 3000,
            enabled: true,
            confirmed: true,
        },
        QualityTarget {
            id: "gateway-lan".to_owned(),
            label: "Gateway LAN".to_owned(),
            host: "192.168.1.1".to_owned(),
            family: "ipv4".to_owned(),
            method: "icmp".to_owned(),
            port: 0,
            path: "lan".to_owned(),
            interval_seconds: 10,
            timeout_ms: 1000,
            enabled: true,
            confirmed: true,
        },
    ]
}

fn demo_settings(edition: DemoEdition) -> QualitySettings {
    let pro = edition == DemoEdition::Pro;
    QualitySettings {
        enabled: true,
        passive_enabled: true,
        active_enabled: true,
        deep_enabled: pro,
        retransmission_enabled: pro,
        congestion_enabled: pro,
        upload_bps: DEMO_UPLOAD_BPS,
        download_bps: DEMO_DOWNLOAD_BPS,
        targets: demo_targets(),
    }
}

fn build_metrics(
    attempts: u64,
    timeouts: u64,
    center_us: u64,
    spread_us: u64,
    jitter_us: u64,
    seed: u64,
) -> QualityMetrics {
    let successes = attempts.saturating_sub(timeouts);
    if successes == 0 {
        return QualityMetrics {
            attempts,
            successes: 0,
            timeouts,
            eligible: attempts,
            observed: attempts,
            ..Default::default()
        };
    }

    let mut histogram = vec![0u64; 20];
    let mut latency_sum_us = 0u64;
    let mut latency_min_us = u64::MAX;
    let mut latency_max_us = 0u64;

    for i in 0..successes {
        let r = (hash64(seed.wrapping_add(i.wrapping_mul(0x9e37_79b9_7f4a_7c15))) >> 11) as f64
            / ((1u64 << 53) as f64);
        // Skewed positive tail for realistic p95/p99 latency distribution.
        let tail = if r > 0.88 {
            1.0 + (r - 0.88) * 10.0
        } else {
            (r - 0.42) * 1.4
        };
        let sample = ((center_us as f64) + (spread_us as f64) * tail)
            .round()
            .clamp(300.0, 2_000_000.0) as u64;
        let bucket = protocol::LATENCY_BOUNDS_US.partition_point(|&bound| bound < sample);
        histogram[bucket.min(19)] += 1;
        latency_sum_us = latency_sum_us.saturating_add(sample);
        latency_min_us = latency_min_us.min(sample);
        latency_max_us = latency_max_us.max(sample);
    }

    QualityMetrics {
        attempts,
        successes,
        timeouts,
        latency_sum_us,
        latency_count: successes,
        latency_min_us,
        latency_max_us,
        histogram_schema: 1,
        histogram,
        jitter_sum_us: jitter_us.saturating_mul(successes),
        jitter_count: successes,
        eligible: attempts,
        observed: attempts,
        excluded: 0,
        dropped: 0,
    }
}

/// Congestion wave in [0.0, 1.0] aligned with our seeded congestion events so
/// latency trends, interface utilization, and congestion events tell one coherent story.
fn congestion_factor(ts_ms: u64, anchor_ms: u64) -> f64 {
    let age_sec = anchor_ms.saturating_sub(ts_ms) as f64 / 1000.0;
    let peaks: &[(f64, f64, f64)] = &[
        (120.0, 480.0, 0.88),     // Recent upload latency-under-load
        (10_800.0, 900.0, 0.95),  // ~3h ago download bufferbloat
        (28_800.0, 720.0, 0.78),  // ~8h ago retransmission spike
        (57_600.0, 1080.0, 0.72), // ~16h ago upload congestion
    ];
    let mut wave: f64 = 0.0;
    for &(center, width, amp) in peaks {
        let d = (age_sec - center) / width;
        let bump = (-d * d).exp() * amp;
        wave = wave.max(bump);
    }
    let ambient = smooth_noise(0x51A1_1700_BEEF_CAFE, ts_ms as f64 / 1000.0, 420.0) * 0.22;
    (wave + ambient).clamp(0.0, 1.0)
}

fn load_device_ids(state: &CollectorState) -> Vec<(String, String)> {
    let inner = state.lock();
    let Some(conn) = inner.storage.sqlite_connection() else {
        return Vec::new();
    };
    let Ok(mut stmt) =
        conn.prepare("SELECT id, mac FROM devices WHERE gateway_id = ?1 ORDER BY id ASC")
    else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([DEMO_GATEWAY_ID], |row| {
        let id: i64 = row.get(0)?;
        let mac: Vec<u8> = row.get(1)?;
        Ok((id.to_string(), crate::realtime::format_mac(&mac)))
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

fn build_batch_for_timestamp(
    ts_ms: u64,
    anchor_ms: u64,
    sequence: u64,
    edition: DemoEdition,
    device_ids: &[(String, String)],
) -> (QualityBatch, Vec<(String, String, String)>) {
    let pro = edition == DemoEdition::Pro;
    let t_sec = ts_ms as f64 / 1000.0;
    let cong = congestion_factor(ts_ms, anchor_ms);
    let seed = hash64(sequence ^ 0xA11C_E000_0000_0001);

    let mut observations = Vec::with_capacity(24);
    let mut attributions = Vec::new();

    // 1. Active probes (available in both Community and Pro)
    let cf_rtt =
        (13_500.0 + cong * 58_000.0 + smooth_noise(seed ^ 1, t_sec, 60.0) * 4_500.0) as u64;
    let cf_loss = if cong > 0.75 && (seed % 5 == 0) { 1 } else { 0 };
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(build_metrics(
            6,
            cf_loss,
            cf_rtt,
            3_200 + (cong * 14_000.0) as u64,
            1_800 + (cong * 9_500.0) as u64,
            seed ^ 11,
        )),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "cloudflare-dns".to_owned(),
            method: "icmp".to_owned(),
            outcome: if cf_loss > 0 {
                "timeout".to_owned()
            } else {
                "success".to_owned()
            },
            address: "1.1.1.1".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    });

    let dns_rtt =
        (18_200.0 + cong * 42_000.0 + smooth_noise(seed ^ 2, t_sec, 90.0) * 5_000.0) as u64;
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(build_metrics(
            4,
            0,
            dns_rtt,
            3_600,
            2_100 + (cong * 6_000.0) as u64,
            seed ^ 12,
        )),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "google-dns".to_owned(),
            method: "dns".to_owned(),
            outcome: "success".to_owned(),
            dns_us: Some(dns_rtt),
            total_us: Some(dns_rtt),
            status_code: Some(0),
            address: "8.8.8.8".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    });

    let https_dns = 5_800 + (cong * 6_000.0) as u64;
    let https_conn = 13_500 + (cong * 34_000.0) as u64;
    let https_tls = 11_200 + (cong * 12_000.0) as u64;
    let https_ttfb = 14_800 + (cong * 18_000.0) as u64;
    let https_total = https_dns + https_conn + https_tls + https_ttfb;
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(build_metrics(
            4,
            0,
            https_total,
            7_500,
            3_400 + (cong * 11_000.0) as u64,
            seed ^ 13,
        )),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "public-https".to_owned(),
            method: "https".to_owned(),
            outcome: "success".to_owned(),
            dns_us: Some(https_dns),
            connect_us: Some(https_conn),
            tls_us: Some(https_tls),
            ttfb_us: Some(https_ttfb),
            total_us: Some(https_total),
            status_code: Some(200),
            address: "104.16.132.229".to_owned(),
        })),
        ..Default::default()
    });

    let lan_rtt = (1_100.0 + smooth_noise(seed ^ 4, t_sec, 45.0) * 700.0) as u64;
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "lan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(build_metrics(6, 0, lan_rtt, 350, 220, seed ^ 14)),
        detail: Some(Detail::Active(ActiveProbeWindow {
            target_id: "gateway-lan".to_owned(),
            method: "icmp".to_owned(),
            outcome: "success".to_owned(),
            address: "192.168.1.1".to_owned(),
            ..Default::default()
        })),
        ..Default::default()
    });

    // 2. WAN & LAN Interface link + qdisc metrics.
    // Link summary rows use empty kind + handle=0 + parent=0 (matching query.rs `--0-0` path aggregation).
    let rx_util =
        (0.14 + cong * 0.74 + smooth_noise(seed ^ 5, t_sec, 120.0) * 0.08).clamp(0.05, 0.96);
    let tx_util =
        (0.12 + cong * 0.78 + smooth_noise(seed ^ 6, t_sec, 95.0) * 0.08).clamp(0.04, 0.95);
    let wan_rx_bps = (DEMO_DOWNLOAD_BPS as f64 * rx_util) as u64;
    let wan_tx_bps = (DEMO_UPLOAD_BPS as f64 * tx_util) as u64;
    let qdisc_drops = if cong > 0.55 {
        ((cong - 0.50) * 48.0) as u64
    } else {
        0
    };
    let backlog = if cong > 0.4 {
        ((cong - 0.35) * 180_000.0) as u64
    } else {
        2_048
    };
    let qlen = if cong > 0.4 {
        ((cong - 0.35) * 85.0) as u64 + 1
    } else {
        1
    };
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: String::new(),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex: 2,
            generation: 1,
            rx_bps: Some(wan_rx_bps),
            tx_bps: Some(wan_tx_bps),
            drops: Some(qdisc_drops),
            errors: Some(0),
            kind: String::new(),
            handle: 0,
            parent: 0,
            rx_bytes: Some(wan_rx_bps * 10 / 8),
            tx_bytes: Some(wan_tx_bps * 10 / 8),
            rx_packets: Some((wan_rx_bps / 9_000).max(10)),
            tx_packets: Some((wan_tx_bps / 7_500).max(10)),
            ..Default::default()
        })),
        ..Default::default()
    });
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: String::new(),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex: 2,
            generation: 1,
            drops: Some(qdisc_drops),
            backlog_bytes: Some(backlog),
            qlen: Some(qlen),
            qdisc_drops: Some(qdisc_drops),
            kind: "fq_codel".to_owned(),
            handle: 0x0001_0000,
            parent: u32::MAX,
            requeues: Some(0),
            overlimits: Some(if cong > 0.65 { 3 } else { 0 }),
            ..Default::default()
        })),
        ..Default::default()
    });

    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "lan".to_owned(),
        family: String::new(),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex: 3,
            generation: 1,
            rx_bps: Some(wan_tx_bps + 8_500_000),
            tx_bps: Some(wan_rx_bps + 12_000_000),
            drops: Some(0),
            errors: Some(0),
            kind: String::new(),
            handle: 0,
            parent: 0,
            rx_bytes: Some((wan_tx_bps + 8_500_000) * 10 / 8),
            tx_bytes: Some((wan_rx_bps + 12_000_000) * 10 / 8),
            rx_packets: Some(1_200),
            tx_packets: Some(2_400),
            ..Default::default()
        })),
        ..Default::default()
    });
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "lan".to_owned(),
        family: String::new(),
        detail: Some(Detail::Interface(InterfaceWindow {
            ifindex: 3,
            generation: 1,
            drops: Some(0),
            backlog_bytes: Some(512),
            qlen: Some(0),
            qdisc_drops: Some(0),
            kind: "noqueue".to_owned(),
            handle: 0x0002_0000,
            parent: u32::MAX,
            requeues: Some(0),
            overlimits: Some(0),
            ..Default::default()
        })),
        ..Default::default()
    });

    // 3. WAN availability & coverage
    observations.push(QualityObservation {
        observed_at_ms: ts_ms,
        path: "wan".to_owned(),
        family: "ipv4".to_owned(),
        metrics: Some(QualityMetrics {
            attempts: 10,
            successes: 10,
            timeouts: 0,
            eligible: 10,
            observed: 10,
            ..Default::default()
        }),
        detail: Some(Detail::Coverage(QualityCoverage {
            reasons: vec!["wan_available".to_owned()],
            ..Default::default()
        })),
        ..Default::default()
    });

    // 4. Passive DNS & Passive TCP per demo client
    let sample_devices = device_ids.len().min(6);
    for idx in 0..sample_devices {
        let dev_idx = ((sequence as usize) + idx * 2) % device_ids.len();
        let (client_id, _) = &device_ids[dev_idx];
        let app = &DEMO_QUALITY_APPS[(dev_idx + (sequence as usize / 3)) % DEMO_QUALITY_APPS.len()];
        let dev_seed = seed ^ hash_str(client_id) ^ (idx as u64 * 0x9E37);

        let tcp_rtt = (app.base_rtt_us as f64
            + cong * 46_000.0
            + smooth_noise(dev_seed, t_sec, 150.0) * 9_000.0) as u64;
        let tcp_jitter = app.jitter_us + (cong * 8_500.0) as u64;
        let attempts = 24 + (dev_seed % 32);

        if pro {
            let flow_id = format!("demo-qf-{sequence}-{idx}");
            let segments = 1_200 + (dev_seed % 2_400);
            let retrans_rate = (app.retrans_ppm as f64) * (1.0 + cong * 3.8);
            let retransmitted = ((segments as f64 * retrans_rate) / 10_000.0).round() as u64;
            let direction = if idx % 3 == 0 { "upload" } else { "download" };
            observations.push(QualityObservation {
                observed_at_ms: ts_ms,
                path: "wan".to_owned(),
                family: "ipv4".to_owned(),
                client_id: client_id.clone(),
                quality_flow_id: flow_id.clone(),
                grant_id: DEMO_PRO_GRANT_ID.to_owned(),
                metrics: Some(build_metrics(
                    attempts,
                    if cong > 0.72 && retransmitted > 20 {
                        1
                    } else {
                        0
                    },
                    tcp_rtt,
                    5_200 + (cong * 12_000.0) as u64,
                    tcp_jitter,
                    dev_seed ^ 0x55,
                )),
                detail: Some(Detail::Tcp(TcpQualityWindow {
                    syn_retries: if cong > 0.65 { 1 } else { 0 },
                    resets: if cong > 0.8 { 1 } else { 0 },
                    zero_windows: if cong > 0.7 { 1 } else { 0 },
                    ecn_ce: if cong > 0.6 { 2 } else { 0 },
                    ece: if cong > 0.6 { 2 } else { 0 },
                    cwr: if cong > 0.6 { 1 } else { 0 },
                    retransmitted: retransmitted.min(segments),
                    segments,
                    direction: direction.to_owned(),
                    incomplete: 0,
                    client_latency_us: (1_400 + (dev_seed % 1_800)) * attempts,
                    client_latency_count: attempts,
                    deep: true,
                })),
            });
            attributions.push((flow_id, client_id.clone(), app.id.to_owned()));
        } else {
            observations.push(QualityObservation {
                observed_at_ms: ts_ms,
                path: "wan".to_owned(),
                family: "ipv4".to_owned(),
                client_id: client_id.clone(),
                metrics: Some(build_metrics(
                    attempts,
                    0,
                    tcp_rtt,
                    5_200 + (cong * 12_000.0) as u64,
                    tcp_jitter,
                    dev_seed ^ 0x55,
                )),
                detail: Some(Detail::Tcp(TcpQualityWindow {
                    syn_retries: if cong > 0.7 { 1 } else { 0 },
                    resets: 0,
                    direction: if idx % 3 == 0 {
                        "upload".to_owned()
                    } else {
                        "download".to_owned()
                    },
                    deep: false,
                    ..Default::default()
                })),
                ..Default::default()
            });
        }

        // Passive DNS for first 2 clients per tick (gateway & client level;
        // keep application attribution on passive_tcp so per-app latency isn't mixed).
        if idx < 2 {
            let scope = if idx == 0 {
                "forwarded_dns"
            } else {
                "client_to_router"
            };
            let dns_obs_rtt = if idx == 0 {
                16_500 + (cong * 28_000.0) as u64
            } else {
                2_400 + (cong * 3_500.0) as u64
            };
            observations.push(QualityObservation {
                observed_at_ms: ts_ms,
                path: "wan".to_owned(),
                family: "ipv4".to_owned(),
                client_id: client_id.clone(),
                metrics: Some(build_metrics(
                    8,
                    0,
                    dns_obs_rtt,
                    2_800,
                    1_400,
                    dev_seed ^ 0x77,
                )),
                detail: Some(Detail::Dns(DnsQualityWindow {
                    scope: scope.to_owned(),
                    rcode: 0,
                })),
                ..Default::default()
            });
        }
    }

    let batch = QualityBatch {
        gateway_id: DEMO_GATEWAY_ID.to_owned(),
        stream_id: DEMO_QUALITY_STREAM.to_owned(),
        sequence,
        boot_id: DEMO_QUALITY_BOOT.to_owned(),
        sent_at_unix_ms: ts_ms,
        quality_protocol_version: protocol::VERSION,
        observations,
        health: Some(QualityHealth {
            dropped_windows: 0,
            reasons: Vec::new(),
            sampling_level: Some(1),
        }),
    };

    (batch, attributions)
}

fn upsert_config_and_health(
    conn: &rusqlite::Connection,
    edition: DemoEdition,
    now_ms: u64,
) -> Result<(), String> {
    let settings = demo_settings(edition);
    let hash = protocol::settings_hash(&settings);
    let desired_bytes = settings.encode_to_vec();
    let ack = QualityConfigAck {
        hash,
        status: "applied".to_owned(),
        reasons: Vec::new(),
        effective: Some(settings),
    };
    let health = QualityHealth {
        dropped_windows: 0,
        reasons: Vec::new(),
        sampling_level: Some(1),
    };

    conn.execute(
        "INSERT OR REPLACE INTO quality_config_desired(gateway, settings) VALUES(?1, ?2)",
        params![DEMO_GATEWAY_ID, desired_bytes],
    )
    .map_err(|e| format!("failed to seed quality_config_desired: {e}"))?;

    conn.execute(
        "INSERT OR REPLACE INTO quality_config_ack(gateway, stream, ack, seen) VALUES(?1, ?2, ?3, ?4)",
        params![
            DEMO_GATEWAY_ID,
            DEMO_QUALITY_STREAM,
            ack.encode_to_vec(),
            now_ms
        ],
    )
    .map_err(|e| format!("failed to seed quality_config_ack: {e}"))?;

    conn.execute(
        "INSERT OR REPLACE INTO quality_agent_health(gateway, stream, seen, health) VALUES(?1, ?2, ?3, ?4)",
        params![
            DEMO_GATEWAY_ID,
            DEMO_QUALITY_STREAM,
            now_ms,
            health.encode_to_vec()
        ],
    )
    .map_err(|e| format!("failed to seed quality_agent_health: {e}"))?;

    if edition == DemoEdition::Pro {
        conn.execute(
            "INSERT OR REPLACE INTO congestion_status(gateway, reason) VALUES(?1, 'ready')",
            [DEMO_GATEWAY_ID],
        )
        .map_err(|e| format!("failed to seed congestion_status: {e}"))?;
    }

    Ok(())
}

fn seed_congestion_events(conn: &rusqlite::Connection, now_ms: u64) -> Result<(), String> {
    let now_sec = (now_ms / 1000) as i64;
    let mac = |idx: usize| crate::realtime::format_mac(&DEMO_DEVICES[idx % DEMO_DEVICES.len()].mac);

    let events = [
        (
            "demo-cong-1",
            "wan",
            "ipv4",
            "upload",
            "latency_under_load",
            "open",
            now_sec - 420,
            now_sec - 20,
            89i64,
            json!([
                "high_utilization",
                "rtt_inflation",
                "qdisc_drops",
                "high_retransmits"
            ]),
            json!({
                "clients": [
                    {"id": mac(0), "bytes": 412_800_000u64},
                    {"id": mac(1), "bytes": 186_400_000u64},
                    {"id": mac(3), "bytes": 64_200_000u64}
                ],
                "applications": [
                    {"id": "icloud", "bytes": 328_500_000u64},
                    {"id": "github", "bytes": 162_100_000u64},
                    {"id": "zoom", "bytes": 98_400_000u64}
                ]
            }),
        ),
        (
            "demo-cong-2",
            "wan",
            "ipv4",
            "download",
            "bufferbloat",
            "closed",
            now_sec - 11_700,
            now_sec - 9_900,
            93i64,
            json!([
                "high_utilization",
                "rtt_inflation",
                "multi_target_rtt",
                "queue_backlog"
            ]),
            json!({
                "clients": [
                    {"id": mac(2), "bytes": 2_480_000_000u64},
                    {"id": mac(4), "bytes": 940_000_000u64},
                    {"id": mac(0), "bytes": 310_000_000u64}
                ],
                "applications": [
                    {"id": "steam", "bytes": 2_120_000_000u64},
                    {"id": "netflix", "bytes": 890_000_000u64},
                    {"id": "youtube", "bytes": 540_000_000u64}
                ]
            }),
        ),
        (
            "demo-cong-3",
            "wan",
            "ipv4",
            "download",
            "retransmission_spike",
            "closed",
            now_sec - 29_520,
            now_sec - 28_080,
            84i64,
            json!(["high_retransmits", "rtt_inflation", "qdisc_drops"]),
            json!({
                "clients": [
                    {"id": mac(2), "bytes": 780_000_000u64},
                    {"id": mac(5), "bytes": 420_000_000u64}
                ],
                "applications": [
                    {"id": "twitch", "bytes": 610_000_000u64},
                    {"id": "discord", "bytes": 280_000_000u64},
                    {"id": "youtube", "bytes": 195_000_000u64}
                ]
            }),
        ),
        (
            "demo-cong-4",
            "wan",
            "ipv4",
            "upload",
            "congestion",
            "closed",
            now_sec - 58_680,
            now_sec - 56_520,
            78i64,
            json!(["high_utilization", "elevated_targets", "qdisc_drops"]),
            json!({
                "clients": [
                    {"id": mac(1), "bytes": 620_000_000u64},
                    {"id": mac(0), "bytes": 345_000_000u64}
                ],
                "applications": [
                    {"id": "icloud", "bytes": 510_000_000u64},
                    {"id": "chatgpt", "bytes": 215_000_000u64},
                    {"id": "github", "bytes": 148_000_000u64}
                ]
            }),
        ),
    ];

    for (
        id,
        path,
        family,
        direction,
        kind,
        state,
        started,
        updated,
        confidence,
        evidence,
        contributors,
    ) in events
    {
        conn.execute(
            "INSERT OR REPLACE INTO congestion_event
            (gateway, id, path, family, direction, kind, state, started, updated, confidence, evidence, contributors, refreshed)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                DEMO_GATEWAY_ID,
                id,
                path,
                family,
                direction,
                kind,
                state,
                started,
                updated,
                confidence,
                evidence.to_string(),
                contributors.to_string(),
                now_sec,
            ],
        )
        .map_err(|e| format!("failed to seed congestion_event {id}: {e}"))?;
    }

    Ok(())
}

/// Seeds 24 hours of realistic Network Quality telemetry into the edition's `QualityStore`.
pub(crate) fn seed_demo_quality(
    state: &CollectorState,
    now_ms: u64,
    edition: DemoEdition,
) -> Result<u64, String> {
    let device_ids = load_device_ids(state);
    let aligned_now = (now_ms / 10_000) * 10_000;

    // Build timeline:
    // - 24h..1h ago at 5-minute step (276 points)
    // - 1h..15m ago at 1-minute step (45 points)
    // - 15m..now at 10-second step (90 points)
    let mut timestamps = Vec::with_capacity(420);
    let day_ago = aligned_now.saturating_sub(24 * 3_600_000);
    let hour_ago = aligned_now.saturating_sub(3_600_000);
    let quarter_ago = aligned_now.saturating_sub(900_000);

    let mut ts = day_ago;
    while ts < hour_ago {
        timestamps.push(ts);
        ts += 300_000;
    }
    ts = hour_ago;
    while ts < quarter_ago {
        timestamps.push(ts);
        ts += 60_000;
    }
    ts = quarter_ago;
    while ts <= aligned_now {
        timestamps.push(ts);
        ts += 10_000;
    }

    let mut sequence = 1u64;
    let res = state
        .quality
        .with_store_mut(|store| -> Result<u64, String> {
            upsert_config_and_health(store.connection(), edition, aligned_now)?;

            for &ts_ms in &timestamps {
                let (batch, attributions) =
                    build_batch_for_timestamp(ts_ms, aligned_now, sequence, edition, &device_ids);
                let digest = Sha256::digest(batch.encode_to_vec());
                let allowed = vec![true; batch.observations.len()];
                store
                    .ingest(&batch, &digest, &allowed, ts_ms)
                    .map_err(|e| {
                        format!("failed to ingest demo quality batch {sequence}: {e:?}")
                    })?;

                if edition == DemoEdition::Pro {
                    for (flow_id, client_id, app_id) in attributions {
                        let _ = store.correct_attribution(
                            DEMO_GATEWAY_ID,
                            DEMO_QUALITY_STREAM,
                            &flow_id,
                            1,
                            Some(&client_id),
                            Some(&app_id),
                            ts_ms,
                            true,
                        );
                    }
                }
                sequence += 1;
            }

            // Clear historical pending rows and receipts so diagnostics start clean.
            store
                .connection()
                .execute("DELETE FROM quality_attribution_pending", [])
                .map_err(|e| format!("failed to clear demo pending attribution: {e}"))?;
            store
                .connection()
                .execute("DELETE FROM quality_receipts", [])
                .map_err(|e| format!("failed to clear demo quality receipts: {e}"))?;

            if edition == DemoEdition::Pro {
                seed_congestion_events(store.connection(), aligned_now)?;
            }

            Ok(sequence)
        });

    match res {
        Some(Ok(next_seq)) => Ok(next_seq),
        Some(Err(err)) => Err(err),
        None => Err("quality store unavailable in demo mode".to_owned()),
    }
}

/// Spawns a background task that ingests a fresh 10-second Network Quality batch
/// into both Pro and Community demo stores so charts and gateway status stay live.
pub(crate) fn spawn_demo_quality_task(
    pro_state: CollectorState,
    community_state: CollectorState,
    start_sequence: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut sequence = start_sequence;
        let mut tick_count = 0u64;
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // First tick fires immediately; skip it so we wait 10s after initial seeding.
        interval.tick().await;

        loop {
            interval.tick().await;
            let now_ms = (unix_time_ms() / 10_000) * 10_000;
            tick_count += 1;
            let run_maintain = tick_count.is_multiple_of(60);

            for (state, edition) in [
                (&pro_state, DemoEdition::Pro),
                (&community_state, DemoEdition::Community),
            ] {
                let state = state.clone();
                let seq = sequence;
                let _ = tokio::task::spawn_blocking(move || {
                    let device_ids = load_device_ids(&state);
                    let (batch, attributions) =
                        build_batch_for_timestamp(now_ms, now_ms, seq, edition, &device_ids);
                    let digest = Sha256::digest(batch.encode_to_vec());
                    let allowed = vec![true; batch.observations.len()];
                    let _ = state.quality.with_store_mut(|store| {
                        let _ = upsert_config_and_health(store.connection(), edition, now_ms);
                        if store.ingest(&batch, &digest, &allowed, now_ms).is_ok()
                            && edition == DemoEdition::Pro
                        {
                            for (flow_id, client_id, app_id) in attributions {
                                let _ = store.correct_attribution(
                                    DEMO_GATEWAY_ID,
                                    DEMO_QUALITY_STREAM,
                                    &flow_id,
                                    1,
                                    Some(&client_id),
                                    Some(&app_id),
                                    now_ms,
                                    true,
                                );
                            }
                            let _ = store
                                .connection()
                                .execute("DELETE FROM quality_attribution_pending", []);
                            let now_sec = (now_ms / 1000) as i64;
                            let _ = store.connection().execute(
                                "UPDATE congestion_event SET updated = ?1, refreshed = ?1 WHERE gateway = ?2 AND id = 'demo-cong-1'",
                                params![now_sec, DEMO_GATEWAY_ID],
                            );
                        }
                        if run_maintain {
                            let _ = store.maintain(now_ms);
                        }
                    });
                })
                .await;
            }
            sequence += 1;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode, header};
    use serde_json::Value;
    use std::path::Path;
    use std::sync::Arc;
    use tower::ServiceExt;

    use crate::classifier::ClassifierHandle;
    use crate::icons::IconCacheConfig;
    use crate::policy::PolicyService;
    use crate::{DeviceIdentifier, GatewayCredential, internal_router, ui};
    use netqmon_geo::GeoProvider;
    use netqmon_storage::{SqliteStorage, Storage};
    use tempfile::tempdir;

    async fn read_json(response: axum::response::Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("parse json")
    }

    #[tokio::test]
    async fn demo_quality_serves_pro_and_community_editions_and_blocks_mutations() {
        let dir = tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        let geo_provider: Arc<dyn GeoProvider> = Arc::new(crate::demo::geo::DemoGeoProvider::new());
        let build = |name: &str, edition: DemoEdition| {
            let q_path = root.join(format!("{name}.quality.sqlite3"));
            let t_dir = root.join(format!("{name}-traffic"));
            let sqlite = SqliteStorage::open_control_plane_in_memory().expect("open sqlite");
            let mut state = CollectorState::with_geo_provider(
                "demo-token",
                Storage::sqlite(sqlite),
                ClassifierHandle::for_demo(),
                Arc::clone(&geo_provider),
                root.clone(),
                DeviceIdentifier::load(Path::new("/disabled/mac-prefixes.json")),
                IconCacheConfig::default(),
                Arc::new(PolicyService::open_in_memory().expect("policy")),
                false,
            )
            .expect("state")
            .with_traffic_store(&t_dir)
            .expect("traffic store");
            state.quality = crate::quality::QualityService::open(&q_path);
            *state.gateway_auth.write().unwrap() = Some(GatewayCredential {
                gateway_id: DEMO_GATEWAY_ID.to_owned(),
                agent_token_hash: [0u8; 32],
            });
            if edition == DemoEdition::Pro {
                state.license.enable_demo_pro_quality();
            }
            state
        };

        let mut pro = build("pro", DemoEdition::Pro);
        let mut community = build("community", DemoEdition::Community);
        let now = unix_time_ms();
        crate::demo::seed::seed_demo_storage(&pro, now, DemoEdition::Pro).expect("seed pro");
        crate::demo::seed::seed_demo_storage(&community, now, DemoEdition::Community)
            .expect("seed community");
        seed_demo_quality(&pro, now, DemoEdition::Pro).expect("seed pro quality");
        seed_demo_quality(&community, now, DemoEdition::Community).expect("seed community quality");

        pro.demo_provider = Some(crate::demo::DemoRealtimeProvider::start_for_edition(
            &pro,
            DemoEdition::Pro,
        ));
        community.demo_provider = Some(crate::demo::DemoRealtimeProvider::start_for_edition(
            &community,
            DemoEdition::Community,
        ));

        let comparison = crate::demo::seed::compute_comparison_summary(&pro, &community, now);
        let app = ui::listener::router_for_demo(
            dir.path(),
            pro.clone(),
            Arc::from("0".repeat(64)),
            internal_router(pro),
            internal_router(community),
            comparison,
        );

        // 1. Pro status, applications, and congestion events succeed
        let res = app
            .clone()
            .oneshot(
                Request::get("/api/quality/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let status_body = read_json(res).await;
        assert_eq!(status_body["data"]["pro"], json!(true));
        assert_eq!(status_body["data"]["status"], json!("healthy"));

        let res = app
            .clone()
            .oneshot(
                Request::get("/api/quality/applications?group_by=id")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let apps_body = read_json(res).await;
        let apps_items = apps_body["data"]["items"].as_array().expect("apps array");
        assert!(
            !apps_items.is_empty(),
            "Pro demo should expose attributed application quality rows"
        );
        assert!(
            apps_items[0]["latency_ms"].as_f64().is_some(),
            "Pro demo application rows should report passive TCP latency"
        );

        let res = app
            .clone()
            .oneshot(
                Request::get("/api/quality/interfaces?group_by=path")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let iface_body = read_json(res).await;
        let wan = iface_body["data"]["items"]
            .as_array()
            .expect("interfaces array")
            .iter()
            .find(|row| row["path"] == "wan")
            .expect("wan interface");
        assert!(
            wan["rx_bps"].as_f64().is_some() && wan["tx_bps"].as_f64().is_some(),
            "WAN interface health should report rx_bps and tx_bps"
        );

        let res = app
            .clone()
            .oneshot(
                Request::get("/api/quality/events")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let events_body = read_json(res).await;
        let events = events_body["data"]["items"].as_array().expect("events");
        assert_eq!(events.len(), 4);
        assert!(
            events[0]["contributors"]["clients"][0]["id"]
                .as_str()
                .is_some_and(|s| s.contains(':')),
            "Congestion event client contributor IDs must be formatted MAC strings"
        );

        // 2. Community status succeeds with pro=false, while Pro-only endpoints return 403
        let res = app
            .clone()
            .oneshot(
                Request::get("/api/quality/status")
                    .header(header::COOKIE, "netqmon_demo_edition=community")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let comm_status = read_json(res).await;
        assert_eq!(comm_status["data"]["pro"], json!(false));
        assert_eq!(comm_status["data"]["status"], json!("healthy"));

        for path in [
            "/api/quality/applications",
            "/api/quality/events",
            "/api/quality/congestion",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header::COOKIE, "netqmon_demo_edition=community")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
        }

        // 3. Mutations to quality config are blocked in demo mode
        let res = app
            .oneshot(
                Request::put("/api/quality/config")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = read_json(res).await;
        assert_eq!(body["error"]["code"], json!("demo_read_only"));
    }
}
