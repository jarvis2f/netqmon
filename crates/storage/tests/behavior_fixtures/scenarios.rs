//! Deterministic synthetic scenarios for the traffic behavior fixture set.
//!
//! Every remote peer comes from an RFC 5737 or RFC 3849 documentation range.
//! Larger fan-out cases combine the three RFC 5737 `/24` blocks with explicit
//! `scope = Internet`; nothing here claims a real-world observation.
#![allow(
    clippy::cast_possible_wrap,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::too_many_lines
)]
#![allow(dead_code)] // Consumed by replay tasks that land after this fixture set.

use std::collections::BTreeSet;
use std::net::IpAddr;

use netqmon_storage::behavior::{
    BehaviorCompleteness, BehaviorDetailLoss, BehaviorGroupKey, BehaviorReasonCode, BehaviorScope,
    BehaviorWindow, DeviceGroupKey, Direction, PortGroupKey,
};
use netqmon_storage::engine::{ApplicationId, DeviceId, GatewayId};

use super::dictionary::{
    GATEWAY_MULTI, GATEWAY_SECONDARY, KNOWN_CALL_APP, KNOWN_GAME_APP, KNOWN_SYNC_APP,
    KNOWN_UPDATE_APP, KNOWN_WEB_APP, UNKNOWN_APP,
};
use super::{
    CoverageSpec, ExpectedFeatures, FixtureWriter, GroupLabel, Rules, Scenario, TrafficContext,
    WINDOW_5M_MS, WINDOW_10M_MS, WINDOW_30M_MS, active_minutes, doc_v4, doc_v6, midnight_window,
    minute_at, noon_window, peer_ip, peer_list, split_total, spread, sum, top10_sum,
};

/// ASCII decimal 64 MiB and SI 1 Mbit/s over ten minutes, kept explicit so the
/// threshold fixtures read against the pinned contract.
const MULTI_PEER_EXACT_UPLOAD: u64 = 67_108_864;
const SUSTAINED_EXACT: u64 = 75_000_000;

pub fn dataset() -> Vec<Scenario> {
    vec![
        window_boundaries(),
        cross_midnight(),
        identity_edges(),
        revision_and_retention(),
        positive_multi_peer_known_app(),
        positive_multi_peer_unknown_app(),
        positive_sustained_upload_backup(),
        positive_sustained_download_update(),
        negative_high_fanout_browsing(),
        negative_bidirectional_call(),
        negative_gaming_quic(),
        negative_concentrated_upload(),
        negative_internal_scope(),
        threshold_multi_peer_exact(),
        threshold_multi_peer_exact_edges(),
        threshold_multi_peer_minute_bytes_below(),
        threshold_multi_peer_peers_below(),
        threshold_multi_peer_bytes_below(),
        threshold_multi_peer_top10_above(),
        threshold_multi_peer_active_minutes_below(),
        threshold_multi_peer_share_below(),
        threshold_sustained_upload_exact(),
        threshold_sustained_upload_bytes_below(),
        threshold_sustained_upload_minutes_below(),
        threshold_sustained_upload_minute_bytes_below(),
        threshold_sustained_upload_share_below(),
        threshold_sustained_download_exact(),
        threshold_sustained_download_bytes_below(),
        threshold_sustained_download_minutes_below(),
        threshold_sustained_download_share_below(),
    ]
}

struct FlowCase {
    name: &'static str,
    description: &'static str,
    scope: BehaviorScope,
    peers: Vec<IpAddr>,
    peer_uploads: Vec<u64>,
    peer_downloads: Vec<u64>,
    upload_minutes: usize,
    download_minutes: usize,
    application_id: ApplicationId,
    is_unknown: bool,
    device_rules: Rules,
    port_rules: Rules,
}

#[allow(clippy::too_many_arguments)]
fn flow_case(
    name: &'static str,
    description: &'static str,
    peers: Vec<IpAddr>,
    peer_uploads: Vec<u64>,
    peer_downloads: Vec<u64>,
    upload_minutes: usize,
    download_minutes: usize,
    application_id: ApplicationId,
    is_unknown: bool,
    device_rules: Rules,
    port_rules: Rules,
) -> FlowCase {
    FlowCase {
        name,
        description,
        scope: BehaviorScope::Internet,
        peers,
        peer_uploads,
        peer_downloads,
        upload_minutes,
        download_minutes,
        application_id,
        is_unknown,
        device_rules,
        port_rules,
    }
}

impl FlowCase {
    fn with_scope(mut self, scope: BehaviorScope) -> Self {
        self.scope = scope;
        self
    }

    fn expected_features(&self) -> ExpectedFeatures {
        let peer_downloads = &self.peer_downloads;
        let accounted = self
            .peer_uploads
            .iter()
            .zip(peer_downloads)
            .filter(|(upload, download)| **upload + **download > 0)
            .count();
        let upload_sessions = self.peer_uploads.iter().filter(|bytes| **bytes > 0).count();
        let download_sessions = peer_downloads.iter().filter(|bytes| **bytes > 0).count();
        let bidirectional = self
            .peer_uploads
            .iter()
            .zip(peer_downloads)
            .filter(|(upload, download)| **upload > 0 && **download > 0)
            .count();
        let upload_bytes = sum(&self.peer_uploads);
        let download_bytes = sum(peer_downloads);
        ExpectedFeatures {
            upload_bytes,
            download_bytes,
            active_upload_minutes: active_minutes(&self.peer_uploads, self.upload_minutes),
            active_download_minutes: active_minutes(peer_downloads, self.download_minutes),
            distinct_remote_ips: u64::try_from(accounted).expect("peer count fits"),
            distinct_remote_ports: 1,
            unique_sessions: u64::try_from(upload_sessions + download_sessions)
                .expect("session count fits"),
            bidirectional_peers: u64::try_from(bidirectional).expect("peer count fits"),
            top10_peer_upload_bytes: top10_sum(&self.peer_uploads),
            unknown_bytes: if self.is_unknown {
                upload_bytes + download_bytes
            } else {
                0
            },
        }
    }

    fn build(self) -> Scenario {
        assert_eq!(self.peers.len(), self.peer_uploads.len());
        assert_eq!(self.peers.len(), self.peer_downloads.len());
        let window = noon_window(WINDOW_10M_MS);
        let mut writer = FixtureWriter::new(vec![window]);
        let gateway_id = GATEWAY_MULTI;
        let device_id = DeviceId(101);
        let context = TrafficContext {
            gateway_id,
            device_id,
            scope: self.scope,
            client_ip: doc_v4(0, 10),
            client_port: 50_000,
            protocol: 6,
            application_id: self.application_id,
            is_unknown: self.is_unknown,
        };
        let started_at_ms = u64::try_from(window.from_ms()).expect("nonnegative window");
        for ((peer, upload), download) in self
            .peers
            .iter()
            .zip(&self.peer_uploads)
            .zip(&self.peer_downloads)
        {
            for (offset, bytes) in split_total(*upload, self.upload_minutes)
                .into_iter()
                .enumerate()
            {
                if bytes == 0 {
                    continue;
                }
                writer.push(
                    context
                        .slice(minute_at(window, offset), *peer, Direction::Upload, bytes)
                        .with_start(started_at_ms),
                );
            }
            for (offset, bytes) in split_total(*download, self.download_minutes)
                .into_iter()
                .enumerate()
            {
                if bytes == 0 {
                    continue;
                }
                writer.push(
                    context
                        .slice(minute_at(window, offset), *peer, Direction::Download, bytes)
                        .with_start(started_at_ms),
                );
            }
        }
        let features = self.expected_features();
        let device_group = BehaviorGroupKey::Device(DeviceGroupKey {
            gateway_id,
            device_id,
            scope: self.scope,
        });
        let port_group = BehaviorGroupKey::Port(PortGroupKey {
            gateway_id,
            device_id,
            client_ip: context.client_ip.into(),
            protocol: context.protocol,
            client_port: context.client_port,
            scope: self.scope,
        });
        Scenario {
            name: self.name,
            description: self.description,
            windows: vec![window],
            inputs: writer.inputs,
            ledger: writer.ledger,
            out_of_window: writer.out_of_window,
            labels: vec![
                GroupLabel {
                    group: device_group,
                    features,
                    rules: self.device_rules.to_map(),
                },
                GroupLabel {
                    group: port_group,
                    features,
                    rules: self.port_rules.to_map(),
                },
            ],
            complete_labels: true,
            coverage: None,
            superseded: Vec::new(),
        }
    }
}

fn window_boundaries() -> Scenario {
    let windows = vec![
        noon_window(WINDOW_5M_MS),
        noon_window(WINDOW_10M_MS),
        noon_window(WINDOW_30M_MS),
    ];
    let mut writer = FixtureWriter::new(windows.clone());
    let context = TrafficContext {
        gateway_id: GATEWAY_MULTI,
        device_id: DeviceId(7),
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(0, 10),
        client_port: 50_000,
        protocol: 6,
        application_id: KNOWN_WEB_APP,
        is_unknown: false,
    };
    let first = u64::try_from(super::NOON_MS).expect("nonnegative anchor");
    // Minutes before the start and at/after the 30-minute end stay uncharged.
    for offset in -1..=32 {
        let minute_ms = super::NOON_MS + i64::from(offset) * super::MINUTE_MS;
        let bytes = if offset < 0 {
            999
        } else {
            1_000 * u64::try_from(offset + 2).expect("positive bytes")
        };
        writer.push(
            context
                .slice(minute_ms, peer_ip(0), Direction::Upload, bytes)
                .with_start(first),
        );
    }
    // A session that started before the window keeps its in-window minutes.
    writer.push(
        context
            .slice(super::NOON_MS, peer_ip(1), Direction::Upload, 4_096)
            .with_start(first - 3_600_000),
    );
    // An explicit zero-byte slice in-window must add nothing to ledger, peers or groups.
    writer.push(
        context
            .slice(super::NOON_MS, peer_ip(2), Direction::Upload, 0)
            .with_start(first),
    );
    Scenario {
        name: "window_boundaries",
        description: "5/10/30 minute windows over minutes before, at and after the half-open bounds.",
        windows,
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels: Vec::new(),
        complete_labels: false,
        coverage: None,
        superseded: Vec::new(),
    }
}

fn cross_midnight() -> Scenario {
    let windows = vec![
        midnight_window(WINDOW_5M_MS),
        midnight_window(WINDOW_10M_MS),
        midnight_window(WINDOW_30M_MS),
    ];
    let midnight = super::BASE_DAY_MS + super::DAY_MS;
    let mut writer = FixtureWriter::new(windows.clone());
    let context = TrafficContext {
        gateway_id: GATEWAY_MULTI,
        device_id: DeviceId(8),
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(1, 10),
        client_port: 50_001,
        protocol: 6,
        application_id: KNOWN_UPDATE_APP,
        is_unknown: false,
    };
    let first = u64::try_from(midnight - WINDOW_30M_MS).expect("nonnegative window");
    for offset in -30..=2 {
        let minute_ms = midnight + i64::from(offset) * super::MINUTE_MS;
        let bytes = 2_000 * u64::try_from(offset + 31).expect("positive bytes");
        writer.push(
            context
                .slice(minute_ms, peer_ip(2), Direction::Download, bytes)
                .with_start(first),
        );
    }
    // Last whole minute of the 30-minute window, charged for both directions.
    writer.push(
        context
            .slice(
                midnight - super::MINUTE_MS,
                peer_ip(3),
                Direction::Upload,
                512,
            )
            .with_start(first),
    );
    Scenario {
        name: "cross_midnight",
        description: "5/10/30 minute windows ending on UTC midnight, including the last whole minute.",
        windows,
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels: Vec::new(),
        complete_labels: false,
        coverage: None,
        superseded: Vec::new(),
    }
}

fn identity_edges() -> Scenario {
    let window = noon_window(WINDOW_10M_MS);
    let mut writer = FixtureWriter::new(vec![window]);
    let start = u64::try_from(window.from_ms()).expect("nonnegative window");
    let v4_client = doc_v4(0, 10);
    let v6_client = doc_v6(10);
    let mapped_client: IpAddr = "::ffff:192.0.2.10"
        .parse()
        .expect("documented v4-mapped address");
    let mapped_remote: IpAddr = "::ffff:203.0.113.9"
        .parse()
        .expect("documented v4-mapped remote address");
    let context = TrafficContext {
        gateway_id: GATEWAY_MULTI,
        device_id: DeviceId(42),
        scope: BehaviorScope::Internet,
        client_ip: v4_client,
        client_port: 50_000,
        protocol: 6,
        application_id: KNOWN_WEB_APP,
        is_unknown: false,
    };
    // One device, two client address families, and an IPv4-mapped duplicate.
    writer.push(
        context
            .slice(minute_at(window, 0), doc_v4(1, 7), Direction::Upload, 1_000)
            .with_start(start),
    );
    writer.push(
        TrafficContext {
            client_ip: mapped_client,
            ..context
        }
        .slice(
            minute_at(window, 0),
            mapped_remote,
            Direction::Download,
            2_000,
        )
        .with_start(start),
    );
    writer.push(
        TrafficContext {
            client_ip: v6_client,
            ..context
        }
        .slice(minute_at(window, 1), doc_v6(20), Direction::Upload, 3_000)
        .with_start(start),
    );
    // Same device id and same client address on a second gateway stays separate.
    writer.push(
        TrafficContext {
            gateway_id: GATEWAY_SECONDARY,
            ..context
        }
        .slice(minute_at(window, 1), doc_v4(1, 7), Direction::Upload, 4_000)
        .with_start(start),
    );
    // One port group reused across two session lifetimes.
    writer.push(
        context
            .slice(minute_at(window, 0), doc_v4(1, 8), Direction::Upload, 5_000)
            .with_start(start - 999_999),
    );
    writer.push(
        context
            .slice(minute_at(window, 1), doc_v4(1, 8), Direction::Upload, 6_000)
            .with_start(start + 60_000),
    );
    // Ephemeral port zero with an Unspecified direction charged to upload.
    writer.push(
        TrafficContext {
            client_ip: doc_v4(0, 11),
            client_port: 0,
            protocol: 17,
            application_id: UNKNOWN_APP,
            is_unknown: true,
            ..context
        }
        .slice(
            minute_at(window, 2),
            doc_v4(1, 9),
            Direction::Unspecified,
            7_000,
        )
        .with_start(start)
        .with_remote_port(53),
    );
    // Unidentified device still keeps its own device and port group.
    writer.push(
        TrafficContext {
            device_id: DeviceId::UNIDENTIFIED,
            client_ip: doc_v4(0, 12),
            client_port: 0,
            ..context
        }
        .slice(
            minute_at(window, 3),
            doc_v4(1, 10),
            Direction::Upload,
            8_000,
        )
        .with_start(start),
    );
    // One paired bidirectional connection: two directed sessions, one peer.
    let paired = TrafficContext {
        device_id: DeviceId(43),
        client_ip: doc_v4(0, 20),
        client_port: 50_001,
        ..context
    };
    writer.push(
        paired
            .slice(
                minute_at(window, 4),
                doc_v4(2, 30),
                Direction::Upload,
                9_000,
            )
            .with_start(start),
    );
    writer.push(
        paired
            .slice(
                minute_at(window, 4),
                doc_v4(2, 30),
                Direction::Download,
                4_000,
            )
            .with_start(start),
    );
    // Non-Internet scopes are recorded for reconciliation but never eligible.
    for (scope, bytes) in [
        (BehaviorScope::Internal, 11_000u64),
        (BehaviorScope::Tunnel, 12_000),
        (BehaviorScope::Unknown, 13_000),
        (BehaviorScope::Unspecified, 14_000),
    ] {
        writer.push(
            TrafficContext { scope, ..paired }
                .slice(
                    minute_at(window, 5),
                    doc_v4(2, 31),
                    Direction::Upload,
                    bytes,
                )
                .with_start(start),
        );
    }

    let port_key = |gateway_id: GatewayId,
                    device_id: DeviceId,
                    client_ip: IpAddr,
                    protocol: u8,
                    client_port: u16,
                    scope: BehaviorScope| {
        BehaviorGroupKey::Port(PortGroupKey {
            gateway_id,
            device_id,
            client_ip: client_ip.into(),
            protocol,
            client_port,
            scope,
        })
    };
    let labels = vec![
        GroupLabel {
            group: port_key(
                GATEWAY_MULTI,
                DeviceId(42),
                v4_client,
                6,
                50_000,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 12_000,
                download_bytes: 2_000,
                unique_sessions: 4,
                distinct_remote_ips: 3,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 12_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: port_key(
                GATEWAY_SECONDARY,
                DeviceId(42),
                v4_client,
                6,
                50_000,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 4_000,
                unique_sessions: 1,
                distinct_remote_ips: 1,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 4_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: port_key(
                GATEWAY_MULTI,
                DeviceId(42),
                v6_client,
                6,
                50_000,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 3_000,
                unique_sessions: 1,
                distinct_remote_ips: 1,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 3_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: port_key(
                GATEWAY_MULTI,
                DeviceId(42),
                doc_v4(0, 11),
                17,
                0,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 7_000,
                unique_sessions: 1,
                distinct_remote_ips: 1,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 7_000,
                unknown_bytes: 7_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: port_key(
                GATEWAY_MULTI,
                DeviceId::UNIDENTIFIED,
                doc_v4(0, 12),
                6,
                0,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 8_000,
                unique_sessions: 1,
                distinct_remote_ips: 1,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 8_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: port_key(
                GATEWAY_MULTI,
                DeviceId(43),
                doc_v4(0, 20),
                6,
                50_001,
                BehaviorScope::Internet,
            ),
            features: ExpectedFeatures {
                upload_bytes: 9_000,
                download_bytes: 4_000,
                unique_sessions: 2,
                bidirectional_peers: 1,
                distinct_remote_ips: 1,
                distinct_remote_ports: 1,
                top10_peer_upload_bytes: 9_000,
                ..ExpectedFeatures::default()
            },
            rules: Rules::NONE.to_map(),
        },
    ];
    Scenario {
        name: "identity_edges",
        description: "Client address families, mapped IPv4, gateway isolation, port reuse, zero ports, unidentified devices, directed pairs and non-Internet scopes.",
        windows: vec![window],
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels,
        complete_labels: false,
        coverage: None,
        superseded: Vec::new(),
    }
}

fn revision_and_retention() -> Scenario {
    let requested = noon_window(WINDOW_10M_MS);
    let retained_from_ms = super::NOON_MS + 120_000;
    let effective =
        BehaviorWindow::new(retained_from_ms, requested.to_ms()).expect("aligned effective window");
    let mut writer = FixtureWriter::new(vec![effective]);
    let start = u64::try_from(effective.from_ms()).expect("nonnegative window");
    let context = TrafficContext {
        gateway_id: GATEWAY_MULTI,
        device_id: DeviceId(50),
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(0, 60),
        client_port: 50_010,
        protocol: 6,
        application_id: KNOWN_SYNC_APP,
        is_unknown: false,
    };
    // Handoff overlap: cold and hot attribution slices of one session and
    // minute are both authoritative, and each is charged exactly once.
    writer.push(
        context
            .slice(
                super::NOON_MS + 240_000,
                peer_ip(3),
                Direction::Upload,
                5_000,
            )
            .with_start(start),
    );
    writer.push(
        context
            .slice(
                super::NOON_MS + 240_000,
                peer_ip(3),
                Direction::Upload,
                7_000,
            )
            .with_start(start),
    );
    // Late attribution correction: the visible row is 12_000 bytes, known.
    writer.push(
        context
            .slice(
                super::NOON_MS + 180_000,
                peer_ip(4),
                Direction::Upload,
                12_000,
            )
            .with_start(start),
    );
    // A minute before the retained floor is clipped out of the effective window.
    writer.push(
        context
            .slice(super::NOON_MS, peer_ip(5), Direction::Upload, 999_999)
            .with_start(start),
    );
    // Pre-correction row replaced by copy-on-write revision.
    writer.push_superseded(
        TrafficContext {
            application_id: UNKNOWN_APP,
            is_unknown: true,
            ..context
        }
        .slice(
            super::NOON_MS + 180_000,
            peer_ip(4),
            Direction::Upload,
            10_000,
        )
        .with_start(start),
    );
    let features = ExpectedFeatures {
        upload_bytes: 24_000,
        unique_sessions: 2,
        distinct_remote_ips: 2,
        distinct_remote_ports: 1,
        top10_peer_upload_bytes: 24_000,
        ..ExpectedFeatures::default()
    };
    let labels = vec![
        GroupLabel {
            group: BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: GATEWAY_MULTI,
                device_id: DeviceId(50),
                scope: BehaviorScope::Internet,
            }),
            features,
            rules: Rules::NONE.to_map(),
        },
        GroupLabel {
            group: BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: GATEWAY_MULTI,
                device_id: DeviceId(50),
                client_ip: context.client_ip.into(),
                protocol: context.protocol,
                client_port: context.client_port,
                scope: BehaviorScope::Internet,
            }),
            features,
            rules: Rules::NONE.to_map(),
        },
    ];
    let coverage = CoverageSpec {
        requested,
        retained_from_ms: Some(retained_from_ms),
        dropped_contributions: 3,
        detail_loss: BehaviorDetailLoss {
            known: true,
            rows: 1,
            bytes: 4_096,
            first_ms: Some(super::NOON_MS + 240_000),
            last_ms: Some(super::NOON_MS + 240_000),
            since_ms: Some(super::NOON_MS),
            overlaps_window: true,
        },
        expected_completeness: BehaviorCompleteness::Partial,
        expected_reason_codes: BTreeSet::from([
            BehaviorReasonCode::DroppedContributions,
            BehaviorReasonCode::DetailLossOverlap,
            BehaviorReasonCode::RetentionClipped,
        ]),
    };
    Scenario {
        name: "revision_and_retention",
        description: "Hot/cold overlap, copy-on-write replacement, retention clipping and dropped contributions over an effective clipped window.",
        windows: vec![effective],
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels,
        complete_labels: true,
        coverage: Some(coverage),
        superseded: writer.superseded,
    }
}

fn positive_multi_peer_known_app() -> Scenario {
    flow_case(
        "positive_multi_peer_known_app",
        "520 Internet peers with 104 MB upload and an even spread; the port group is a multi-peer upload and the device group is also sustained upload.",
        peer_list(520),
        spread(104_000_000, 520),
        spread(15_600_000, 520),
        10,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: true,
            sustained_download: false,
        },
        Rules {
            multi_peer_upload: true,
            ..Rules::NONE
        },
    )
    .build()
}

fn positive_multi_peer_unknown_app() -> Scenario {
    flow_case(
        "positive_multi_peer_unknown_app",
        "540 unattributed Internet peers with 86.4 MB upload; unknown bytes equal all accounted bytes.",
        peer_list(540),
        spread(86_400_000, 540),
        spread(10_800_000, 540),
        10,
        10,
        ApplicationId(0),
        true,
        Rules {
            multi_peer_upload: false,
            sustained_upload: true,
            sustained_download: false,
        },
        Rules {
            multi_peer_upload: true,
            ..Rules::NONE
        },
    )
    .build()
}

fn positive_sustained_upload_backup() -> Scenario {
    flow_case(
        "positive_sustained_upload_backup",
        "Three peers with 90 MB upload, the shape of a bulk backup; sustained device upload only.",
        peer_list(3),
        vec![30_000_000; 3],
        vec![500_000; 3],
        10,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: true,
            sustained_download: false,
        },
        Rules::NONE,
    )
    .build()
}

fn positive_sustained_download_update() -> Scenario {
    flow_case(
        "positive_sustained_download_update",
        "Three peers with 90 MB download, the shape of a bulk update; sustained device download only.",
        peer_list(3),
        vec![500_000; 3],
        vec![30_000_000; 3],
        10,
        10,
        KNOWN_UPDATE_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: false,
            sustained_download: true,
        },
        Rules::NONE,
    )
    .build()
}

fn negative_high_fanout_browsing() -> Scenario {
    flow_case(
        "negative_high_fanout_browsing",
        "600 peers with only 60 kB upload and 300 kB download; high fan-out must not look like a multi-peer upload.",
        peer_list(600),
        spread(60_000, 600),
        spread(300_000, 600),
        10,
        10,
        KNOWN_WEB_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn negative_bidirectional_call() -> Scenario {
    flow_case(
        "negative_bidirectional_call",
        "Four peers with a balanced 50/50 audio-video pattern; neither direction dominates.",
        peer_list(4),
        spread(20_000_000, 4),
        spread(20_000_000, 4),
        10,
        10,
        KNOWN_CALL_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn negative_gaming_quic() -> Scenario {
    flow_case(
        "negative_gaming_quic",
        "40 peers over many short connections with 5 MB upload against 20 MB download; upload share is far below the sustained gate.",
        peer_list(40),
        spread(5_000_000, 40),
        spread(20_000_000, 40),
        10,
        10,
        KNOWN_GAME_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn negative_concentrated_upload() -> Scenario {
    let mut peer_uploads = vec![6_000_000; 10];
    peer_uploads.extend(spread(40_000_000, 590));
    flow_case(
        "negative_concentrated_upload",
        "600 peers, but ten peers carry 60 MB of the 100 MB upload, above the top-10 share cap.",
        peer_list(600),
        peer_uploads,
        spread(10_000_000, 600),
        10,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: true,
            sustained_download: false,
        },
        Rules::NONE,
    )
    .build()
}

fn negative_internal_scope() -> Scenario {
    flow_case(
        "negative_internal_scope",
        "The multi-peer shape inside a LAN: 520 peers and 104 MB upload on the Internal scope are never eligible.",
        peer_list(520),
        spread(104_000_000, 520),
        spread(15_600_000, 520),
        10,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .with_scope(BehaviorScope::Internal)
    .build()
}

fn threshold_multi_peer_exact() -> Scenario {
    flow_case(
        "threshold_multi_peer_exact",
        "Exactly 500 peers, exactly 64 MiB upload, 100% upload share, ten active minutes: the multi-peer gate is inclusive.",
        peer_list(500),
        spread(MULTI_PEER_EXACT_UPLOAD, 500),
        vec![0; 500],
        10,
        0,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules {
            multi_peer_upload: true,
            ..Rules::NONE
        },
    )
    .build()
}

fn threshold_multi_peer_peers_below() -> Scenario {
    flow_case(
        "threshold_multi_peer_peers_below",
        "499 peers with the exact 64 MiB upload: one peer below the fan-out gate.",
        peer_list(499),
        spread(MULTI_PEER_EXACT_UPLOAD, 499),
        vec![0; 499],
        10,
        0,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_multi_peer_bytes_below() -> Scenario {
    flow_case(
        "threshold_multi_peer_bytes_below",
        "500 peers with one byte less than 64 MiB upload: the byte gate fails alone.",
        peer_list(500),
        spread(MULTI_PEER_EXACT_UPLOAD - 1, 500),
        vec![0; 500],
        10,
        0,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_multi_peer_top10_above() -> Scenario {
    let mut peer_uploads = vec![3_355_446];
    peer_uploads.extend(vec![3_355_443; 9]);
    peer_uploads.extend(spread(33_554_431, 490));
    flow_case(
        "threshold_multi_peer_top10_above",
        "500 peers and exactly 64 MiB upload, but the top ten peers hold one unit more than half the upload.",
        peer_list(500),
        peer_uploads,
        vec![0; 500],
        10,
        0,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_multi_peer_active_minutes_below() -> Scenario {
    flow_case(
        "threshold_multi_peer_active_minutes_below",
        "500 peers and exactly 64 MiB upload compressed into four minutes: the active-minute gate fails.",
        peer_list(500),
        spread(MULTI_PEER_EXACT_UPLOAD, 500),
        vec![0; 500],
        4,
        0,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_multi_peer_share_below() -> Scenario {
    flow_case(
        "threshold_multi_peer_share_below",
        "500 peers and exactly 64 MiB upload against 28,760,942 bytes download: upload share misses 70% by twenty units of the fixed-point product.",
        peer_list(500),
        spread(MULTI_PEER_EXACT_UPLOAD, 500),
        spread(28_760_942, 500),
        10,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_upload_exact() -> Scenario {
    flow_case(
        "threshold_sustained_upload_exact",
        "Exactly 75 MB upload, eight active upload minutes and exactly 80% upload share: the sustained upload gate is inclusive.",
        peer_list(1),
        vec![SUSTAINED_EXACT],
        vec![18_750_000],
        8,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: true,
            sustained_download: false,
        },
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_upload_bytes_below() -> Scenario {
    flow_case(
        "threshold_sustained_upload_bytes_below",
        "One byte below 75 MB upload with eight active minutes and a passing share; only the byte gate fails.",
        peer_list(1),
        vec![SUSTAINED_EXACT - 1],
        vec![18_749_999],
        8,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_upload_minutes_below() -> Scenario {
    flow_case(
        "threshold_sustained_upload_minutes_below",
        "Exactly 75 MB upload compressed into seven active minutes; the continuity gate fails.",
        peer_list(1),
        vec![SUSTAINED_EXACT],
        vec![18_750_000],
        7,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_upload_share_below() -> Scenario {
    flow_case(
        "threshold_sustained_upload_share_below",
        "Exactly 75 MB upload against 18,750,001 bytes download: upload share misses 80% by eighty units of the fixed-point product.",
        peer_list(1),
        vec![SUSTAINED_EXACT],
        vec![18_750_001],
        8,
        10,
        KNOWN_SYNC_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_download_exact() -> Scenario {
    flow_case(
        "threshold_sustained_download_exact",
        "Exactly 75 MB download, eight active download minutes and exactly 80% download share: the sustained download gate is inclusive.",
        peer_list(1),
        vec![18_750_000],
        vec![SUSTAINED_EXACT],
        10,
        8,
        KNOWN_UPDATE_APP,
        false,
        Rules {
            multi_peer_upload: false,
            sustained_upload: false,
            sustained_download: true,
        },
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_download_bytes_below() -> Scenario {
    flow_case(
        "threshold_sustained_download_bytes_below",
        "One byte below 75 MB download with eight active minutes and a passing share; only the byte gate fails.",
        peer_list(1),
        vec![18_749_999],
        vec![SUSTAINED_EXACT - 1],
        10,
        8,
        KNOWN_UPDATE_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_download_minutes_below() -> Scenario {
    flow_case(
        "threshold_sustained_download_minutes_below",
        "Exactly 75 MB download compressed into seven active minutes; the continuity gate fails.",
        peer_list(1),
        vec![18_750_000],
        vec![SUSTAINED_EXACT],
        10,
        7,
        KNOWN_UPDATE_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_sustained_download_share_below() -> Scenario {
    flow_case(
        "threshold_sustained_download_share_below",
        "Exactly 75 MB download against 18,750,001 bytes upload: download share misses 80% by eighty units of the fixed-point product.",
        peer_list(1),
        vec![18_750_001],
        vec![SUSTAINED_EXACT],
        10,
        8,
        KNOWN_UPDATE_APP,
        false,
        Rules::NONE,
        Rules::NONE,
    )
    .build()
}

fn threshold_multi_peer_exact_edges() -> Scenario {
    // Exactly 500 peers, 70,000,000 B upload + 30,000,000 B download (exact 70% share),
    // exact 50% top-10 share (35,000,000 B across top 10 peers), exact 5 active minutes
    // (minute 4 has exact 65,536 B, minute 5 has 65,535 B so it stays inactive).
    let window = noon_window(WINDOW_10M_MS);
    let mut writer = FixtureWriter::new(vec![window]);
    let gateway_id = GATEWAY_MULTI;
    let device_id = DeviceId(102);
    let context = TrafficContext {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(0, 22),
        client_port: 50_022,
        protocol: 6,
        application_id: KNOWN_SYNC_APP,
        is_unknown: false,
    };
    let start = u64::try_from(window.from_ms()).expect("nonnegative window");
    let peers = peer_list(500);

    // Top 10 peers: 3,500,000 B each across minutes 0..4 (875,000 B/min each).
    for peer in &peers[..10] {
        for m in 0..4 {
            writer.push(
                context
                    .slice(minute_at(window, m), *peer, Direction::Upload, 875_000)
                    .with_start(start),
            );
        }
    }
    // Remaining 490 peers: 35,000,000 B total.
    // Put exact 65,536 B on minute 4 (peer 10), 65,535 B on minute 5 (peer 11),
    // and distribute the rest across minutes 0..4.
    writer.push(
        context
            .slice(minute_at(window, 4), peers[10], Direction::Upload, 65_536)
            .with_start(start),
    );
    writer.push(
        context
            .slice(minute_at(window, 5), peers[11], Direction::Upload, 65_535)
            .with_start(start),
    );
    let remaining_total = 35_000_000_u64 - 65_536 - 65_535;
    let remaining_shares = spread(remaining_total, 488);
    for (idx, (peer, bytes)) in peers[12..].iter().zip(remaining_shares).enumerate() {
        writer.push(
            context
                .slice(minute_at(window, idx % 4), *peer, Direction::Upload, bytes)
                .with_start(start),
        );
    }
    // Download 30,000,000 B on peer 0 in minute 0 -> exact 70% upload share.
    writer.push(
        context
            .slice(
                minute_at(window, 0),
                peers[0],
                Direction::Download,
                30_000_000,
            )
            .with_start(start),
    );

    let features = ExpectedFeatures {
        upload_bytes: 70_000_000,
        download_bytes: 30_000_000,
        active_upload_minutes: 5,
        active_download_minutes: 1,
        distinct_remote_ips: 500,
        distinct_remote_ports: 1,
        unique_sessions: 501,
        bidirectional_peers: 1,
        top10_peer_upload_bytes: 35_000_000,
        unknown_bytes: 0,
    };
    let device_group = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
    });
    let port_group = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id,
        device_id,
        client_ip: context.client_ip.into(),
        protocol: context.protocol,
        client_port: context.client_port,
        scope: BehaviorScope::Internet,
    });
    Scenario {
        name: "threshold_multi_peer_exact_edges",
        description: "Exact 70% upload share, exact 50% top-10 share, exact 5 active minutes with 65,536 B active and 65,535 B inactive minutes.",
        windows: vec![window],
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels: vec![
            GroupLabel {
                group: device_group,
                features,
                rules: Rules::NONE.to_map(),
            },
            GroupLabel {
                group: port_group,
                features,
                rules: Rules {
                    multi_peer_upload: true,
                    ..Rules::NONE
                }
                .to_map(),
            },
        ],
        complete_labels: true,
        coverage: None,
        superseded: Vec::new(),
    }
}

fn threshold_multi_peer_minute_bytes_below() -> Scenario {
    // Same as exact edges except minute 4 has 65,535 B (one byte below active minute floor),
    // leaving only 4 active minutes -> MultiPeerUpload misses.
    let window = noon_window(WINDOW_10M_MS);
    let mut writer = FixtureWriter::new(vec![window]);
    let gateway_id = GATEWAY_MULTI;
    let device_id = DeviceId(103);
    let context = TrafficContext {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(0, 23),
        client_port: 50_023,
        protocol: 6,
        application_id: KNOWN_SYNC_APP,
        is_unknown: false,
    };
    let start = u64::try_from(window.from_ms()).expect("nonnegative window");
    let peers = peer_list(500);

    for peer in &peers[..10] {
        for m in 0..4 {
            writer.push(
                context
                    .slice(minute_at(window, m), *peer, Direction::Upload, 875_000)
                    .with_start(start),
            );
        }
    }
    writer.push(
        context
            .slice(minute_at(window, 4), peers[10], Direction::Upload, 65_535)
            .with_start(start),
    );
    let remaining_shares = spread(35_000_000_u64 - 65_535, 489);
    for (idx, (peer, bytes)) in peers[11..].iter().zip(remaining_shares).enumerate() {
        writer.push(
            context
                .slice(minute_at(window, idx % 4), *peer, Direction::Upload, bytes)
                .with_start(start),
        );
    }
    writer.push(
        context
            .slice(
                minute_at(window, 0),
                peers[0],
                Direction::Download,
                30_000_000,
            )
            .with_start(start),
    );

    let features = ExpectedFeatures {
        upload_bytes: 70_000_000,
        download_bytes: 30_000_000,
        active_upload_minutes: 4,
        active_download_minutes: 1,
        distinct_remote_ips: 500,
        distinct_remote_ports: 1,
        unique_sessions: 501,
        bidirectional_peers: 1,
        top10_peer_upload_bytes: 35_000_000,
        unknown_bytes: 0,
    };
    let device_group = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
    });
    let port_group = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id,
        device_id,
        client_ip: context.client_ip.into(),
        protocol: context.protocol,
        client_port: context.client_port,
        scope: BehaviorScope::Internet,
    });
    Scenario {
        name: "threshold_multi_peer_minute_bytes_below",
        description: "500 peers and 70% share, but fifth upload minute is 65,535 B (one byte below active minute floor).",
        windows: vec![window],
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels: vec![
            GroupLabel {
                group: device_group,
                features,
                rules: Rules::NONE.to_map(),
            },
            GroupLabel {
                group: port_group,
                features,
                rules: Rules::NONE.to_map(),
            },
        ],
        complete_labels: true,
        coverage: None,
        superseded: Vec::new(),
    }
}

fn threshold_sustained_upload_minute_bytes_below() -> Scenario {
    // 75,000,000 B upload across 8 minutes where minute 7 has 65,535 B -> only 7 active minutes.
    let window = noon_window(WINDOW_10M_MS);
    let mut writer = FixtureWriter::new(vec![window]);
    let gateway_id = GATEWAY_MULTI;
    let device_id = DeviceId(104);
    let context = TrafficContext {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
        client_ip: doc_v4(0, 24),
        client_port: 50_024,
        protocol: 6,
        application_id: KNOWN_SYNC_APP,
        is_unknown: false,
    };
    let start = u64::try_from(window.from_ms()).expect("nonnegative window");
    let peer = peer_ip(0);
    let big_minutes = split_total(SUSTAINED_EXACT - 65_535, 7);
    for (m, bytes) in big_minutes.into_iter().enumerate() {
        writer.push(
            context
                .slice(minute_at(window, m), peer, Direction::Upload, bytes)
                .with_start(start),
        );
    }
    writer.push(
        context
            .slice(minute_at(window, 7), peer, Direction::Upload, 65_535)
            .with_start(start),
    );

    let features = ExpectedFeatures {
        upload_bytes: SUSTAINED_EXACT,
        download_bytes: 0,
        active_upload_minutes: 7,
        active_download_minutes: 0,
        distinct_remote_ips: 1,
        distinct_remote_ports: 1,
        unique_sessions: 1,
        bidirectional_peers: 0,
        top10_peer_upload_bytes: SUSTAINED_EXACT,
        unknown_bytes: 0,
    };
    let device_group = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id,
        device_id,
        scope: BehaviorScope::Internet,
    });
    let port_group = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id,
        device_id,
        client_ip: context.client_ip.into(),
        protocol: context.protocol,
        client_port: context.client_port,
        scope: BehaviorScope::Internet,
    });
    Scenario {
        name: "threshold_sustained_upload_minute_bytes_below",
        description: "75 MB upload with eighth minute at 65,535 B (one byte below active minute floor), leaving 7 active minutes.",
        windows: vec![window],
        inputs: writer.inputs,
        ledger: writer.ledger,
        out_of_window: writer.out_of_window,
        labels: vec![
            GroupLabel {
                group: device_group,
                features,
                rules: Rules::NONE.to_map(),
            },
            GroupLabel {
                group: port_group,
                features,
                rules: Rules::NONE.to_map(),
            },
        ],
        complete_labels: true,
        coverage: None,
        superseded: Vec::new(),
    }
}
