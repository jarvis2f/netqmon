//! Mandatory F1–F9 test fixtures derived from P00-C/REPORT.md §5.2.
//!
//! Each fixture declares canonical input events independently of any production
//! storage helpers, covering short flows, long flows, 5-tuple reuse, OOO/late/
//! duplicate batches + boot restart, crash recovery, shared CDN SNI/DNS,
//! unknown vs `protocol:<id>`, IPv6 multi-address devices, and cross-retention
//! attribution transfers.

use crate::model::{
    BASE_ALIGNED_MS, CanonicalBatch, CanonicalDeviceObs, CanonicalDnsObs, CanonicalFlowDelta,
    DAY_MS, DirectionKind, EvidenceAttribution, LifecycleKind, MINUTE_MS, OracleEvent,
    OracleRetentionPolicy, OracleScenario, ScopeKind,
};

fn mac(last: u8) -> Vec<u8> {
    vec![0x02, 0x11, 0x22, 0x33, 0x44, last]
}

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Vec<u8> {
    vec![a, b, c, d]
}

fn ipv6_ula(last: u16) -> Vec<u8> {
    let mut ip = vec![0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let be = last.to_be_bytes();
    ip[14] = be[0];
    ip[15] = be[1];
    ip
}

fn ipv6_global(last: u16) -> Vec<u8> {
    let mut ip = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let be = last.to_be_bytes();
    ip[14] = be[0];
    ip[15] = be[1];
    ip
}

fn app_attr(
    app: &str,
    cat: &str,
    org: &str,
    proto: &str,
    domain: Option<&str>,
    conf: f64,
) -> EvidenceAttribution {
    EvidenceAttribution {
        domain: domain.map(ToOwned::to_owned),
        organization_id: org.to_owned(),
        application_id: app.to_owned(),
        category_id: cat.to_owned(),
        traffic_role: "streaming".to_owned(),
        protocol_id: proto.to_owned(),
        organization_confidence: conf,
        application_confidence: conf,
        protocol_confidence: conf,
        reason: format!("oracle:{app}"),
        evidence_json: "[]".to_owned(),
    }
}

fn proto_only_attr(proto: &str, conf: f64) -> EvidenceAttribution {
    EvidenceAttribution {
        protocol_id: proto.to_owned(),
        protocol_confidence: conf,
        reason: format!("protocol:{proto}"),
        ..EvidenceAttribution::default()
    }
}

/// F1: 1,000 short flows (<5s, <5m checkpoint) across 5 minute boundaries,
/// including zero-byte `Active`/`Idle`/`Ended` lifecycle control deltas.
#[must_use]
pub fn f1_short_flows_and_zero_byte_lifecycle() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x01);
    let mac2 = mac(0x02);
    let c1 = ipv4(10, 0, 1, 10);
    let c2 = ipv4(10, 0, 1, 11);
    let c_unidentified = ipv4(10, 0, 1, 99);

    let mut events = Vec::new();
    for minute_idx in 0_u64..5 {
        let batch_ts = t0 + minute_idx * MINUTE_MS;
        let mut flows = Vec::with_capacity(250);
        for i in 0_u64..200 {
            let flow_idx = minute_idx * 200 + i;
            let is_download = flow_idx % 2 == 0;
            let (client_ip, client_mac) = match flow_idx % 5 {
                0 | 1 => (c1.clone(), mac1.clone()),
                2 | 3 => (c2.clone(), mac2.clone()),
                _ => (c_unidentified.clone(), Vec::new()),
            };
            let bytes = 1_000 + (flow_idx % 17) * 100;
            let pkts = 4 + (flow_idx % 5);
            let start = batch_ts + (i * 200);
            let end = start + 1_500;
            let attr = if flow_idx % 3 == 0 {
                app_attr(
                    "youtube",
                    "video",
                    "google",
                    "quic",
                    Some("rr1.googlevideo.com"),
                    0.95,
                )
            } else {
                app_attr(
                    "cloudflare",
                    "cdn",
                    "cloudflare",
                    "tls",
                    Some("cdn.example.com"),
                    0.90,
                )
            };

            let emit_separate_zero_end = flow_idx % 4 == 0;
            flows.push(CanonicalFlowDelta {
                ip_version: 4,
                protocol: if flow_idx % 3 == 0 { 17 } else { 6 },
                client_ip: client_ip.clone(),
                client_port: u32::try_from(30_000 + flow_idx).unwrap_or(65_000),
                remote_ip: ipv4(
                    93,
                    184,
                    216,
                    u8::try_from(10 + (flow_idx % 20)).unwrap_or(10),
                ),
                remote_port: 443,
                direction: if is_download {
                    DirectionKind::Download
                } else {
                    DirectionKind::Upload
                },
                scope: ScopeKind::Internet,
                upload_bytes: if is_download { 0 } else { bytes },
                download_bytes: if is_download { bytes } else { 0 },
                packets: pkts,
                first_seen_unix_ms: start,
                last_seen_unix_ms: end,
                lifecycle: if emit_separate_zero_end {
                    LifecycleKind::Active
                } else {
                    LifecycleKind::Ended
                },
                client_mac: client_mac.clone(),
                policy_flow_id: format!("pf-f1-{flow_idx}"),
                attribution: attr.clone(),
            });

            if emit_separate_zero_end {
                flows.push(CanonicalFlowDelta {
                    ip_version: 4,
                    protocol: if flow_idx % 3 == 0 { 17 } else { 6 },
                    client_ip,
                    client_port: u32::try_from(30_000 + flow_idx).unwrap_or(65_000),
                    remote_ip: ipv4(
                        93,
                        184,
                        216,
                        u8::try_from(10 + (flow_idx % 20)).unwrap_or(10),
                    ),
                    remote_port: 443,
                    direction: if is_download {
                        DirectionKind::Download
                    } else {
                        DirectionKind::Upload
                    },
                    scope: ScopeKind::Internet,
                    upload_bytes: 0,
                    download_bytes: 0,
                    packets: 0,
                    first_seen_unix_ms: start,
                    last_seen_unix_ms: end + 500,
                    lifecycle: LifecycleKind::Ended,
                    client_mac,
                    policy_flow_id: format!("pf-f1-{flow_idx}"),
                    attribution: attr,
                });
            }
        }

        let devices = if minute_idx == 0 {
            vec![
                CanonicalDeviceObs {
                    mac: mac1.clone(),
                    ip: c1.clone(),
                    hostname: "laptop-1".to_owned(),
                    last_seen_unix_ms: t0,
                },
                CanonicalDeviceObs {
                    mac: mac2.clone(),
                    ip: c2.clone(),
                    hostname: "phone-2".to_owned(),
                    last_seen_unix_ms: t0,
                },
            ]
        } else {
            Vec::new()
        };

        events.push(OracleEvent::IngestBatch(CanonicalBatch {
            gateway_id: "gw-1".to_owned(),
            boot_id: "boot-f1".to_owned(),
            sequence: minute_idx + 1,
            sent_at: batch_ts,
            received_at: batch_ts + 100,
            flows,
            devices,
            dns: Vec::new(),
        }));
    }

    OracleScenario {
        id: "F1",
        name: "F1_short_flows_and_zero_byte_lifecycle",
        description: "1,000 short (<5s) flows across 5 minutes with 250 zero-byte Ended control deltas",
        use_disk_storage: false,
        events,
    }
}

/// F2: Long flow (>90m) crossing CORRECTION_WINDOW_MS (30m) and hour boundary,
/// with reclassification at minute 45 after earlier minutes expired correction window.
#[must_use]
pub fn f2_long_flow_across_correction_window() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x11);
    let c1 = ipv4(10, 0, 2, 10);
    let r1 = ipv4(172, 217, 14, 110);

    let mut events = Vec::new();
    let initial_attr = proto_only_attr("tls", 0.70);
    let late_app = app_attr(
        "youtube",
        "video",
        "google",
        "tls",
        Some("www.youtube.com"),
        0.96,
    );

    let template_flow = |minute_idx: u64, lifecycle: LifecycleKind| CanonicalFlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: c1.clone(),
        client_port: 51_000,
        remote_ip: r1.clone(),
        remote_port: 443,
        direction: DirectionKind::Download,
        scope: ScopeKind::Internet,
        upload_bytes: 0,
        download_bytes: 10_000,
        packets: 10,
        first_seen_unix_ms: t0,
        last_seen_unix_ms: t0 + minute_idx * MINUTE_MS + 30_000,
        lifecycle,
        client_mac: mac1.clone(),
        policy_flow_id: "pf-f2-long".to_owned(),
        attribution: initial_attr.clone(),
    };

    for m in 0_u64..95 {
        let batch_ts = t0 + m * MINUTE_MS;
        let lifecycle = if m == 94 {
            LifecycleKind::Ended
        } else {
            LifecycleKind::Active
        };
        let mut flow = template_flow(m, lifecycle);
        if m >= 45 {
            flow.attribution = late_app.clone();
        }

        let devices = if m == 0 {
            vec![CanonicalDeviceObs {
                mac: mac1.clone(),
                ip: c1.clone(),
                hostname: "tv-living".to_owned(),
                last_seen_unix_ms: t0,
            }]
        } else {
            Vec::new()
        };

        events.push(OracleEvent::IngestBatch(CanonicalBatch {
            gateway_id: "gw-1".to_owned(),
            boot_id: "boot-f2".to_owned(),
            sequence: m + 1,
            sent_at: batch_ts,
            received_at: batch_ts + 50,
            flows: vec![flow],
            devices,
            dns: Vec::new(),
        }));

        if m == 44 {
            events.push(OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: template_flow(44, LifecycleKind::Active),
                attribution: late_app.clone(),
                received_at: t0 + 45 * MINUTE_MS,
            });
        }
    }
    events.push(OracleEvent::RollUpHourAndDay {
        now_ms: t0 + 2 * DAY_MS,
    });

    OracleScenario {
        id: "F2",
        name: "F2_long_flow_across_correction_window",
        description: "95-minute flow crossing 30m correction window and 1h rollup boundary",
        use_disk_storage: false,
        events,
    }
}

/// F3: High-rate 5-tuple port reuse within 10 seconds where Flow B's `Ended` arrives late
/// and only Flow B is reclassified.
#[must_use]
pub fn f3_high_rate_five_tuple_port_reuse() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x21);
    let c1 = ipv4(10, 0, 3, 10);
    let r1 = ipv4(93, 184, 216, 34);

    let mk_flow = |first_seen: u64,
                   last_seen: u64,
                   bytes: u64,
                   lifecycle: LifecycleKind,
                   pf_id: &str,
                   attr: EvidenceAttribution| CanonicalFlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: c1.clone(),
        client_port: 50_000,
        remote_ip: r1.clone(),
        remote_port: 443,
        direction: DirectionKind::Upload,
        scope: ScopeKind::Internet,
        upload_bytes: bytes,
        download_bytes: 0,
        packets: if bytes > 0 { 5 } else { 0 },
        first_seen_unix_ms: first_seen,
        last_seen_unix_ms: last_seen,
        lifecycle,
        client_mac: mac1.clone(),
        policy_flow_id: pf_id.to_owned(),
        attribution: attr,
    };

    let flow_a = mk_flow(
        t0,
        t0 + 1_500,
        1_000,
        LifecycleKind::Ended,
        "pf-f3-a",
        app_attr(
            "slack",
            "collab",
            "salesforce",
            "tls",
            Some("slack.com"),
            0.90,
        ),
    );
    let flow_b_active = mk_flow(
        t0 + 2_000,
        t0 + 3_500,
        2_000,
        LifecycleKind::Active,
        "pf-f3-b",
        EvidenceAttribution::default(),
    );
    let flow_c = mk_flow(
        t0 + 4_000,
        t0 + 5_500,
        4_000,
        LifecycleKind::Ended,
        "pf-f3-c",
        app_attr("zoom", "collab", "zoom", "tls", Some("zoom.us"), 0.90),
    );
    let flow_b_delayed_end = mk_flow(
        t0 + 2_000,
        t0 + 3_500,
        0,
        LifecycleKind::Ended,
        "pf-f3-b",
        EvidenceAttribution::default(),
    );
    let attr_b = app_attr(
        "youtube",
        "video",
        "google",
        "tls",
        Some("youtube.com"),
        0.95,
    );

    OracleScenario {
        id: "F3",
        name: "F3_five_tuple_port_reuse",
        description: "3 adjacent flows sharing identical 5-tuple within 10s; Flow B End delayed; reclassify Flow B only",
        use_disk_storage: false,
        events: vec![
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f3".to_owned(),
                sequence: 1,
                sent_at: t0,
                received_at: t0 + 1_600,
                flows: vec![flow_a],
                devices: vec![CanonicalDeviceObs {
                    mac: mac1,
                    ip: c1,
                    hostname: "workstation".to_owned(),
                    last_seen_unix_ms: t0,
                }],
                dns: Vec::new(),
            }),
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f3".to_owned(),
                sequence: 2,
                sent_at: t0,
                received_at: t0 + 3_600,
                flows: vec![flow_b_active],
                devices: Vec::new(),
                dns: Vec::new(),
            }),
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f3".to_owned(),
                sequence: 3,
                sent_at: t0,
                received_at: t0 + 5_600,
                flows: vec![flow_c],
                devices: Vec::new(),
                dns: Vec::new(),
            }),
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f3".to_owned(),
                sequence: 4,
                sent_at: t0,
                received_at: t0 + 7_000,
                flows: vec![flow_b_delayed_end.clone()],
                devices: Vec::new(),
                dns: Vec::new(),
            }),
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_b_delayed_end,
                attribution: attr_b,
                received_at: t0 + 7_500,
            },
        ],
    }
}

/// F4: Out-of-order seq (seq=3 before seq=2), 3x duplicate seq=2, 40m-late cached batch,
/// and agent boot_id restart resetting sequence=1.
#[must_use]
pub fn f4_out_of_order_late_duplicate_and_boot_restart() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x31);
    let c1 = ipv4(10, 0, 4, 10);
    let r1 = ipv4(1, 1, 1, 1);
    let r2 = ipv4(8, 8, 8, 8);
    let attr = app_attr(
        "cloudflare",
        "cdn",
        "cloudflare",
        "tls",
        Some("one.one.one.one"),
        0.90,
    );

    let seq1 = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-old".to_owned(),
        sequence: 1,
        sent_at: t0,
        received_at: t0 + 100,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 41_001,
            remote_ip: r1.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 1_000,
            packets: 2,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 5_000,
            lifecycle: LifecycleKind::Active,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f4-1".to_owned(),
            attribution: attr.clone(),
        }],
        devices: vec![CanonicalDeviceObs {
            mac: mac1.clone(),
            ip: c1.clone(),
            hostname: "dev-f4".to_owned(),
            last_seen_unix_ms: t0,
        }],
        dns: Vec::new(),
    };

    let seq3 = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-old".to_owned(),
        sequence: 3,
        sent_at: t0 + 2 * MINUTE_MS,
        received_at: t0 + 2 * MINUTE_MS + 100,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 41_001,
            remote_ip: r1.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 3_000,
            packets: 6,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 2 * MINUTE_MS + 5_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f4-1".to_owned(),
            attribution: attr.clone(),
        }],
        devices: Vec::new(),
        dns: Vec::new(),
    };

    let seq2 = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-old".to_owned(),
        sequence: 2,
        sent_at: t0 + MINUTE_MS,
        received_at: t0 + 2 * MINUTE_MS + 200,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 41_001,
            remote_ip: r1,
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 2_000,
            packets: 4,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + MINUTE_MS + 5_000,
            lifecycle: LifecycleKind::Active,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f4-1".to_owned(),
            attribution: attr.clone(),
        }],
        devices: Vec::new(),
        dns: Vec::new(),
    };

    // Cached for ~40 minutes (event at T0+3m, sent_at at T0+42m).
    let seq4_late = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-old".to_owned(),
        sequence: 4,
        sent_at: t0 + 42 * MINUTE_MS,
        received_at: t0 + 42 * MINUTE_MS + 100,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 41_002,
            remote_ip: r2.clone(),
            remote_port: 443,
            direction: DirectionKind::Upload,
            scope: ScopeKind::Internet,
            upload_bytes: 5_000,
            download_bytes: 0,
            packets: 10,
            first_seen_unix_ms: t0 + 3 * MINUTE_MS,
            last_seen_unix_ms: t0 + 3 * MINUTE_MS + 10_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f4-2".to_owned(),
            attribution: attr.clone(),
        }],
        devices: Vec::new(),
        dns: Vec::new(),
    };

    // New boot_id resets sequence = 1.
    let reboot_seq1 = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-new".to_owned(),
        sequence: 1,
        sent_at: t0 + 45 * MINUTE_MS,
        received_at: t0 + 45 * MINUTE_MS + 100,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: c1,
            client_port: 41_003,
            remote_ip: r2,
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 7_000,
            packets: 14,
            first_seen_unix_ms: t0 + 45 * MINUTE_MS,
            last_seen_unix_ms: t0 + 45 * MINUTE_MS + 2_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1,
            policy_flow_id: "pf-f4-3".to_owned(),
            attribution: attr,
        }],
        devices: Vec::new(),
        dns: Vec::new(),
    };

    OracleScenario {
        id: "F4",
        name: "F4_ooo_late_dup_and_boot_restart",
        description: "Out-of-order seq=3 before seq=2, 3x duplicate seq=2, 40m-late cached batch, and boot_id restart seq=1",
        use_disk_storage: false,
        events: vec![
            OracleEvent::IngestBatch(seq1),
            OracleEvent::IngestBatch(seq3),
            OracleEvent::IngestBatch(seq2.clone()),
            OracleEvent::IngestBatch(seq2.clone()),
            OracleEvent::IngestBatch(seq2),
            OracleEvent::IngestBatch(seq4_late),
            OracleEvent::IngestBatch(reboot_seq1),
        ],
    }
}

/// F5: Crash recovery before 5m FLOW_CHECKPOINT_MS boundary, followed by replay & continuation.
/// Uses current wall-clock minute so `SqliteStorage::open` startup pruning treats the
/// session as genuinely active rather than 3-year-stale.
#[must_use]
pub fn f5_crash_recovery_before_checkpoint() -> OracleScenario {
    let wall_now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(BASE_ALIGNED_MS as u128, |d| d.as_millis()),
    )
    .unwrap_or(BASE_ALIGNED_MS);
    let t0 = (wall_now_ms / MINUTE_MS) * MINUTE_MS;
    let mac1 = mac(0x41);
    let c1 = ipv4(10, 0, 5, 10);
    let r1 = ipv4(151, 101, 1, 69);
    let attr = app_attr(
        "fastly",
        "cdn",
        "fastly",
        "tls",
        Some("cdn.fastly.net"),
        0.92,
    );

    let b1 = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-f5".to_owned(),
        sequence: 1,
        sent_at: t0,
        received_at: t0 + 1_000,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 52_001,
            remote_ip: r1.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 10_000,
            packets: 10,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 10_000,
            lifecycle: LifecycleKind::Active,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f5-1".to_owned(),
            attribution: attr.clone(),
        }],
        devices: vec![CanonicalDeviceObs {
            mac: mac1.clone(),
            ip: c1.clone(),
            hostname: "desktop-f5".to_owned(),
            last_seen_unix_ms: t0,
        }],
        dns: Vec::new(),
    };

    let b2_cont = CanonicalBatch {
        gateway_id: "gw-1".to_owned(),
        boot_id: "boot-f5".to_owned(),
        sequence: 2,
        sent_at: t0 + 30_000,
        received_at: t0 + 31_000,
        flows: vec![CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1,
            client_port: 52_001,
            remote_ip: r1,
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 5_000,
            packets: 5,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 30_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1,
            policy_flow_id: "pf-f5-1".to_owned(),
            attribution: attr,
        }],
        devices: Vec::new(),
        dns: Vec::new(),
    };

    OracleScenario {
        id: "F5",
        name: "F5_crash_recovery_checkpoint",
        description: "Persist active flow <5m checkpoint, simulate Collector restart, replay ACKed batch seq=1, continue seq=2 to Ended",
        use_disk_storage: true,
        events: vec![
            OracleEvent::IngestBatch(b1.clone()),
            OracleEvent::SimulateCrashRestart,
            OracleEvent::IngestBatch(b1),
            OracleEvent::IngestBatch(b2_cont),
        ],
    }
}

/// F6: Shared CDN anycast IP carrying 3 distinct SNI/DNS domains & apps concurrently.
#[must_use]
pub fn f6_shared_cdn_ip_multi_domain() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x51);
    let c1 = ipv4(10, 0, 6, 10);
    let cdn_ip = ipv4(104, 16, 132, 229);

    let flows = vec![
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 40_001,
            remote_ip: cdn_ip.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 10_000,
            packets: 10,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 5_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f6-1".to_owned(),
            attribution: app_attr(
                "app_x",
                "productivity",
                "org_x",
                "tls",
                Some("cdn-x.example.com"),
                0.95,
            ),
        },
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 40_002,
            remote_ip: cdn_ip.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 20_000,
            packets: 20,
            first_seen_unix_ms: t0 + 1_000,
            last_seen_unix_ms: t0 + 6_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f6-2".to_owned(),
            attribution: app_attr(
                "app_y",
                "media",
                "org_y",
                "tls",
                Some("cdn-y.example.com"),
                0.95,
            ),
        },
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 40_003,
            remote_ip: cdn_ip.clone(),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 5_000,
            packets: 5,
            first_seen_unix_ms: t0 + 2_000,
            last_seen_unix_ms: t0 + 7_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f6-3".to_owned(),
            attribution: EvidenceAttribution {
                domain: Some("plain-web.example.net".to_owned()),
                protocol_id: "tls".to_owned(),
                protocol_confidence: 0.90,
                ..EvidenceAttribution::default()
            },
        },
    ];

    OracleScenario {
        id: "F6",
        name: "F6_shared_cdn_multi_domain",
        description: "Single CDN IP serving 3 concurrent flows with distinct SNI/DNS domains and apps",
        use_disk_storage: false,
        events: vec![OracleEvent::IngestBatch(CanonicalBatch {
            gateway_id: "gw-1".to_owned(),
            boot_id: "boot-f6".to_owned(),
            sequence: 1,
            sent_at: t0,
            received_at: t0 + 8_000,
            flows,
            devices: vec![CanonicalDeviceObs {
                mac: mac1,
                ip: c1.clone(),
                hostname: "cdn-client".to_owned(),
                last_seen_unix_ms: t0,
            }],
            dns: vec![
                CanonicalDnsObs {
                    client_ip: c1.clone(),
                    domain: "cdn-x.example.com".to_owned(),
                    answer_ip: cdn_ip.clone(),
                    record_type: 1,
                    ttl_seconds: 300,
                    observed_at_unix_ms: t0.saturating_sub(1_000),
                },
                CanonicalDnsObs {
                    client_ip: c1.clone(),
                    domain: "cdn-y.example.com".to_owned(),
                    answer_ip: cdn_ip.clone(),
                    record_type: 1,
                    ttl_seconds: 300,
                    observed_at_unix_ms: t0.saturating_sub(500),
                },
                CanonicalDnsObs {
                    client_ip: c1,
                    domain: "plain-web.example.net".to_owned(),
                    answer_ip: cdn_ip,
                    record_type: 1,
                    ttl_seconds: 300,
                    observed_at_unix_ms: t0,
                },
            ],
        })],
    }
}

/// F7: Orthogonal `Unknown` vs `protocol:<id>` classification across (app+proto),
/// (unknown+proto), and (unknown+unknown).
#[must_use]
pub fn f7_unknown_vs_protocol_orthogonal() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x61);
    let c1 = ipv4(10, 0, 7, 10);

    let flows = vec![
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: c1.clone(),
            client_port: 42_001,
            remote_ip: ipv4(142, 250, 1, 1),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 60_000,
            packets: 60,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 1_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f7-a".to_owned(),
            attribution: app_attr(
                "youtube",
                "video",
                "google",
                "quic",
                Some("youtube.com"),
                0.95,
            ),
        },
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 42_002,
            remote_ip: ipv4(198, 51, 100, 1),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 30_000,
            packets: 30,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 2_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f7-b".to_owned(),
            attribution: proto_only_attr("tls", 0.85),
        },
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: c1.clone(),
            client_port: 42_003,
            remote_ip: ipv4(203, 0, 113, 1),
            remote_port: 9999,
            direction: DirectionKind::Upload,
            scope: ScopeKind::Internet,
            upload_bytes: 10_000,
            download_bytes: 0,
            packets: 10,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 3_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f7-c".to_owned(),
            attribution: EvidenceAttribution::default(),
        },
    ];

    OracleScenario {
        id: "F7",
        name: "F7_unknown_vs_protocol_orthogonal",
        description: "Known app+quic (60kB), unknown+tls (30kB), pure unknown+unknown (10kB)",
        use_disk_storage: false,
        events: vec![OracleEvent::IngestBatch(CanonicalBatch {
            gateway_id: "gw-1".to_owned(),
            boot_id: "boot-f7".to_owned(),
            sequence: 1,
            sent_at: t0,
            received_at: t0 + 4_000,
            flows,
            devices: vec![CanonicalDeviceObs {
                mac: mac1,
                ip: c1,
                hostname: "f7-host".to_owned(),
                last_seen_unix_ms: t0,
            }],
            dns: Vec::new(),
        })],
    }
}

/// F8: IPv6 dual-stack + temporary privacy address + multi-IP device + Internal scope + unidentified device.
#[must_use]
pub fn f8_ipv6_multi_addr_and_internal_scope() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS;
    let mac1 = mac(0x71);
    let ip4 = ipv4(192, 168, 1, 50);
    let ip6_slaac = ipv6_global(0x0050);
    let ip6_temp = ipv6_global(0x1234);
    let nas_ip6 = ipv6_ula(0x0002);

    let attr_web = app_attr("web", "web", "unknown", "tls", Some("example.org"), 0.90);
    let attr_internal = app_attr("smb", "storage", "unknown", "smb", None, 0.95);

    let flows = vec![
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: ip4.clone(),
            client_port: 43_001,
            remote_ip: ipv4(93, 184, 216, 40),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 12_000,
            packets: 12,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 1_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v4".to_owned(),
            attribution: attr_web.clone(),
        },
        CanonicalFlowDelta {
            ip_version: 6,
            protocol: 6,
            client_ip: ip6_slaac.clone(),
            client_port: 43_002,
            remote_ip: ipv6_global(0x9999),
            remote_port: 443,
            direction: DirectionKind::Upload,
            scope: ScopeKind::Internet,
            upload_bytes: 8_000,
            download_bytes: 0,
            packets: 8,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 2_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v6-ext".to_owned(),
            attribution: attr_web.clone(),
        },
        CanonicalFlowDelta {
            ip_version: 6,
            protocol: 6,
            client_ip: ip6_temp.clone(),
            client_port: 43_003,
            remote_ip: nas_ip6,
            remote_port: 445,
            direction: DirectionKind::Upload,
            scope: ScopeKind::Internal,
            upload_bytes: 5_000,
            download_bytes: 0,
            packets: 5,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 3_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: mac1.clone(),
            policy_flow_id: "pf-f8-v6-lan".to_owned(),
            attribution: attr_internal,
        },
        // Unidentified client (no MAC / not in devices table -> device_id = 0)
        CanonicalFlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: ipv4(192, 168, 1, 200),
            client_port: 43_004,
            remote_ip: ipv4(93, 184, 216, 41),
            remote_port: 443,
            direction: DirectionKind::Download,
            scope: ScopeKind::Internet,
            upload_bytes: 0,
            download_bytes: 3_000,
            packets: 3,
            first_seen_unix_ms: t0,
            last_seen_unix_ms: t0 + 4_000,
            lifecycle: LifecycleKind::Ended,
            client_mac: Vec::new(),
            policy_flow_id: "pf-f8-unid".to_owned(),
            attribution: attr_web,
        },
    ];

    OracleScenario {
        id: "F8",
        name: "F8_ipv6_multi_addr_and_internal_scope",
        description: "Dual-stack + IPv6 temp addr collapsing to 1 device, Internal vs Internet scope, plus unidentified device_id=0",
        use_disk_storage: false,
        events: vec![OracleEvent::IngestBatch(CanonicalBatch {
            gateway_id: "gw-1".to_owned(),
            boot_id: "boot-f8".to_owned(),
            sequence: 1,
            sent_at: t0,
            received_at: t0 + 5_000,
            flows,
            devices: vec![
                CanonicalDeviceObs {
                    mac: mac1.clone(),
                    ip: ip4,
                    hostname: "dualstack-host".to_owned(),
                    last_seen_unix_ms: t0,
                },
                CanonicalDeviceObs {
                    mac: mac1.clone(),
                    ip: ip6_slaac,
                    hostname: "dualstack-host".to_owned(),
                    last_seen_unix_ms: t0 + 100,
                },
                CanonicalDeviceObs {
                    mac: mac1,
                    ip: ip6_temp,
                    hostname: "dualstack-host".to_owned(),
                    last_seen_unix_ms: t0 + 200,
                },
            ],
            dns: Vec::new(),
        })],
    }
}

/// F9: Progressive + 3x idempotent reclassification AND cross-retention tier transfer
/// (late batch whose minute bucket is pruned while hour/day tiers still exist).
#[must_use]
pub fn f9_late_evidence_and_cross_retention_transfer() -> OracleScenario {
    let t0 = BASE_ALIGNED_MS + 10 * DAY_MS;
    let two_days_ago = t0 - 2 * DAY_MS;
    let mac1 = mac(0x81);
    let c1 = ipv4(10, 0, 9, 10);

    // Part A: Recent flow at t0 undergoing Unknown -> DNS -> SNI -> 3x Manual override
    let flow_recent = CanonicalFlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: c1.clone(),
        client_port: 44_001,
        remote_ip: ipv4(198, 18, 0, 1),
        remote_port: 443,
        direction: DirectionKind::Download,
        scope: ScopeKind::Internet,
        upload_bytes: 0,
        download_bytes: 50_000,
        packets: 50,
        first_seen_unix_ms: t0,
        last_seen_unix_ms: t0 + 5_000,
        lifecycle: LifecycleKind::Ended,
        client_mac: mac1.clone(),
        policy_flow_id: "pf-f9-recent".to_owned(),
        attribution: EvidenceAttribution::default(),
    };

    let step_dns = EvidenceAttribution {
        domain: Some("video.example.com".to_owned()),
        reason: "dns".to_owned(),
        ..EvidenceAttribution::default()
    };
    let step_sni = app_attr(
        "vimeo",
        "video",
        "vimeo",
        "tls",
        Some("video.example.com"),
        0.85,
    );
    let step_manual = app_attr(
        "youtube",
        "video",
        "google",
        "tls",
        Some("youtube.com"),
        0.99,
    );

    // Part B: Late batch with sent_at = two_days_ago, ingested at received_at = t0.
    // Minute bucket is expired when retention(minute_days=1) runs at t0+5_000,
    // while flow_rollup_contributions (expires_at = t0+30m) and hour/day tiers persist!
    let flow_cross_tier = CanonicalFlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: c1.clone(),
        client_port: 44_002,
        remote_ip: ipv4(198, 18, 0, 2),
        remote_port: 443,
        direction: DirectionKind::Download,
        scope: ScopeKind::Internet,
        upload_bytes: 0,
        download_bytes: 40_000,
        packets: 40,
        first_seen_unix_ms: two_days_ago,
        last_seen_unix_ms: two_days_ago + 5_000,
        lifecycle: LifecycleKind::Ended,
        client_mac: mac1.clone(),
        policy_flow_id: "pf-f9-cross".to_owned(),
        attribution: EvidenceAttribution::default(),
    };

    OracleScenario {
        id: "F9",
        name: "F9_late_evidence_idempotency_and_cross_retention",
        description: "Progressive 3x idempotent reclassify + cross-retention transfer where minute expired and hour/day persist",
        use_disk_storage: false,
        events: vec![
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f9".to_owned(),
                sequence: 1,
                sent_at: t0,
                received_at: t0,
                flows: vec![flow_recent.clone()],
                devices: vec![CanonicalDeviceObs {
                    mac: mac1,
                    ip: c1,
                    hostname: "f9-client".to_owned(),
                    last_seen_unix_ms: t0,
                }],
                dns: Vec::new(),
            }),
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-f9".to_owned(),
                sequence: 2,
                sent_at: two_days_ago,
                received_at: t0,
                flows: vec![flow_cross_tier.clone()],
                devices: Vec::new(),
                dns: Vec::new(),
            }),
            // Materialize hour & day rollups for two_days_ago
            OracleEvent::RollUpHourAndDay {
                now_ms: t0 + DAY_MS,
            },
            // Expire minute tier (>1 day old) while contribution expires_at = t0+30m is still active
            OracleEvent::RunRetention {
                now_ms: t0 + 1_000,
                policy: OracleRetentionPolicy {
                    flow_sessions_days: 7,
                    dns_days: 7,
                    minute_days: 1,
                    hour_days: 365,
                    day_days: 365,
                },
            },
            // Progressive + 3x idempotent reclassify on recent flow
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_recent.clone(),
                attribution: step_dns,
                received_at: t0 + 1_500,
            },
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_recent.clone(),
                attribution: step_sni,
                received_at: t0 + 2_000,
            },
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_recent.clone(),
                attribution: step_manual.clone(),
                received_at: t0 + 2_500,
            },
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_recent.clone(),
                attribution: step_manual.clone(),
                received_at: t0 + 2_600,
            },
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_recent,
                attribution: step_manual.clone(),
                received_at: t0 + 2_700,
            },
            // Cross-retention reclassify on two_days_ago flow + subsequent rollup pass
            OracleEvent::ReclassifyFlow {
                gateway_id: "gw-1".to_owned(),
                flow: flow_cross_tier,
                attribution: step_manual,
                received_at: t0 + 3_000,
            },
            OracleEvent::RollUpHourAndDay {
                now_ms: t0 + DAY_MS,
            },
        ],
    }
}

#[must_use]
pub fn all_fixtures() -> Vec<OracleScenario> {
    vec![
        f1_short_flows_and_zero_byte_lifecycle(),
        f2_long_flow_across_correction_window(),
        f3_high_rate_five_tuple_port_reuse(),
        f4_out_of_order_late_duplicate_and_boot_restart(),
        f5_crash_recovery_before_checkpoint(),
        f6_shared_cdn_ip_multi_domain(),
        f7_unknown_vs_protocol_orthogonal(),
        f8_ipv6_multi_addr_and_internal_scope(),
        f9_late_evidence_and_cross_retention_transfer(),
    ]
}
