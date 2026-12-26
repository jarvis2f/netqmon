use netqmon_protocol::v1::probe_result::Outcome;
use netqmon_protocol::v1::{
    FaviconProbeResult, FlowDelta, FlowLifecycle, FlowScope, NatType, PathType, ProbeResult,
    TelemetryBatch,
};
use netqmon_protocol::{
    ContentEncoding, PROTOCOL_VERSION, TelemetryFlows, decode_telemetry_batch,
    encode_telemetry_batch,
};
use prost::Message as _;

fn base_envelope() -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "gateway-a".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 7,
        sent_at: 1_700_000_000_000,
        agent_version: "1.2.3".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        ..TelemetryBatch::default()
    }
}

fn assert_flow_fields_eq(actual: &FlowDelta, expected: &FlowDelta) {
    assert_eq!(actual.ip_version, expected.ip_version);
    assert_eq!(actual.protocol, expected.protocol);
    assert_eq!(actual.client_ip, expected.client_ip);
    assert_eq!(actual.client_port, expected.client_port);
    assert_eq!(actual.remote_ip, expected.remote_ip);
    assert_eq!(actual.remote_port, expected.remote_port);
    assert_eq!(actual.direction, expected.direction);
    assert_eq!(actual.upload_bytes, expected.upload_bytes);
    assert_eq!(actual.download_bytes, expected.download_bytes);
    assert_eq!(actual.packets, expected.packets);
    assert_eq!(actual.first_seen_unix_ms, expected.first_seen_unix_ms);
    assert_eq!(actual.last_seen_unix_ms, expected.last_seen_unix_ms);
    assert_eq!(actual.tcp_flags, expected.tcp_flags);
    assert_eq!(actual.lifecycle, expected.lifecycle);
    assert_eq!(actual.client_mac, expected.client_mac);
    assert_eq!(actual.protocol_hint, expected.protocol_hint);
    assert_eq!(actual.scope, expected.scope);
    assert_eq!(actual.path_type, expected.path_type);
    assert_eq!(actual.nat, expected.nat);
    assert_eq!(actual.source_segment, expected.source_segment);
    assert_eq!(actual.destination_segment, expected.destination_segment);
    assert_eq!(actual.policy_flow_id, expected.policy_flow_id);
}

fn assert_probe_result_fields_eq(actual: &ProbeResult, expected: &ProbeResult) {
    assert_eq!(actual.request_id, expected.request_id);
    assert_eq!(actual.observed_at_unix_ms, expected.observed_at_unix_ms);
    assert_eq!(actual.status, expected.status);
    match (&actual.outcome, &expected.outcome) {
        (Some(Outcome::Favicon(actual)), Some(Outcome::Favicon(expected))) => {
            assert_eq!(actual.target_ip, expected.target_ip);
            assert_eq!(actual.port, expected.port);
            assert_eq!(actual.sha256, expected.sha256);
        }
        (None, None) => {}
        (actual, expected) => {
            panic!("probe result outcome mismatch: {actual:?} != {expected:?}");
        }
    }
}

fn collect_flows(flows: &[FlowDelta]) -> TelemetryFlows {
    let mut collected = TelemetryFlows::default();
    for flow in flows {
        collected.push(flow.clone());
    }
    collected
}

fn saturating_totals(flows: &[FlowDelta]) -> (u64, u64) {
    flows.iter().fold((0_u64, 0_u64), |(bytes, packets), flow| {
        (
            bytes
                .saturating_add(flow.upload_bytes)
                .saturating_add(flow.download_bytes),
            packets.saturating_add(flow.packets),
        )
    })
}

fn assert_matches_telemetry_batch(
    flows: &TelemetryFlows,
    expected_flows: &[FlowDelta],
    envelope: &TelemetryBatch,
    threshold: usize,
    expected_encoding: ContentEncoding,
) -> TelemetryBatch {
    let full_batch = TelemetryBatch {
        flows: expected_flows.to_vec(),
        ..envelope.clone()
    };
    let flows_only = TelemetryBatch {
        flows: expected_flows.to_vec(),
        ..TelemetryBatch::default()
    };
    assert_eq!(flows.count(), u64::try_from(expected_flows.len()).unwrap());
    assert_eq!(flows.encoded_len(), flows_only.encoded_len());
    assert_eq!(
        full_batch.encoded_len(),
        envelope.encoded_len() + flows.encoded_len()
    );

    let encoded = flows.encode(envelope, threshold).unwrap();
    assert_eq!(encoded.encoding, expected_encoding);
    let decoded = decode_telemetry_batch(&encoded.body, encoded.encoding).unwrap();

    let ordinary = encode_telemetry_batch(&full_batch, threshold).unwrap();
    assert_eq!(ordinary.encoding, expected_encoding);
    let ordinary_decoded = decode_telemetry_batch(&ordinary.body, ordinary.encoding).unwrap();

    assert_eq!(decoded.gateway_id, envelope.gateway_id);
    assert_eq!(decoded.boot_id, envelope.boot_id);
    assert_eq!(decoded.sequence, envelope.sequence);
    assert_eq!(decoded.sent_at, envelope.sent_at);
    assert_eq!(decoded.agent_version, envelope.agent_version);
    assert_eq!(decoded.protocol_version, envelope.protocol_version);
    assert_eq!(decoded.dns_observations, envelope.dns_observations);
    assert_eq!(decoded.device_observations, envelope.device_observations);
    assert_eq!(decoded.health, envelope.health);
    assert_eq!(
        decoded.device_discovery_observations,
        envelope.device_discovery_observations
    );
    assert_eq!(decoded.probe_results.len(), envelope.probe_results.len());
    for (actual, expected) in decoded.probe_results.iter().zip(&envelope.probe_results) {
        assert_probe_result_fields_eq(actual, expected);
    }

    assert_eq!(decoded.flows.len(), expected_flows.len());
    assert_eq!(decoded.flows.len(), ordinary_decoded.flows.len());
    for (actual, expected) in decoded.flows.iter().zip(expected_flows) {
        assert_flow_fields_eq(actual, expected);
    }
    assert_eq!(decoded.flows, ordinary_decoded.flows);
    assert_eq!(
        decoded
            .flows
            .iter()
            .map(|flow| flow.policy_flow_id.as_str())
            .collect::<Vec<_>>(),
        expected_flows
            .iter()
            .map(|flow| flow.policy_flow_id.as_str())
            .collect::<Vec<_>>()
    );

    assert_eq!(decoded.gateway_id, ordinary_decoded.gateway_id);
    assert_eq!(decoded.boot_id, ordinary_decoded.boot_id);
    assert_eq!(decoded.sequence, ordinary_decoded.sequence);
    assert_eq!(decoded.sent_at, ordinary_decoded.sent_at);
    assert_eq!(decoded.agent_version, ordinary_decoded.agent_version);
    assert_eq!(decoded.protocol_version, ordinary_decoded.protocol_version);
    assert_eq!(decoded.dns_observations, ordinary_decoded.dns_observations);
    assert_eq!(
        decoded.device_observations,
        ordinary_decoded.device_observations
    );
    assert_eq!(decoded.health, ordinary_decoded.health);
    assert_eq!(
        decoded.device_discovery_observations,
        ordinary_decoded.device_discovery_observations
    );
    assert_eq!(decoded.probe_results, ordinary_decoded.probe_results);
    assert_eq!(decoded.encoded_len(), full_batch.encoded_len());
    if expected_encoding == ContentEncoding::Identity {
        assert_eq!(encoded.body.len(), ordinary.body.len());
        assert_eq!(encoded.body.len(), full_batch.encoded_len());
    }
    decoded
}

fn synthetic_flow(index: usize) -> FlowDelta {
    let index_u64 = u64::try_from(index).unwrap();
    FlowDelta {
        ip_version: if index % 3 == 0 { 6 } else { 4 },
        protocol: [6_u32, 17, 1][index % 3],
        client_ip: if index % 3 == 0 {
            vec![
                0x20,
                0x01,
                0x0d,
                0xb8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                u8::try_from(index % 255 + 1).unwrap(),
            ]
        } else {
            vec![192, 0, 2, u8::try_from(index % 250 + 1).unwrap()]
        },
        client_port: 1024 + u32::try_from(index % 60_000).unwrap(),
        remote_ip: vec![
            198,
            51,
            u8::try_from(index % 256).unwrap(),
            u8::try_from((index / 256) % 256).unwrap(),
        ],
        remote_port: [443_u32, 53, 80, 8080][index % 4],
        direction: [0_i32, 1, 2][index % 3],
        upload_bytes: (index_u64 * 13) % 100_000,
        download_bytes: (index_u64 * 17) % 200_000,
        packets: (index_u64 * 19) % 10_000,
        first_seen_unix_ms: 1_700_000_000_000 + index_u64,
        last_seen_unix_ms: 1_700_000_000_500 + index_u64,
        tcp_flags: u32::try_from(index % 64).unwrap(),
        lifecycle: [
            FlowLifecycle::Active,
            FlowLifecycle::Idle,
            FlowLifecycle::Ended,
        ][index % 3] as i32,
        client_mac: vec![
            0x02,
            0,
            0,
            0,
            u8::try_from(index % 256).unwrap(),
            u8::try_from((index / 256) % 256).unwrap(),
        ],
        protocol_hint: String::new(),
        scope: [FlowScope::Internet, FlowScope::Internal, FlowScope::Tunnel][index % 3] as i32,
        path_type: [PathType::Forwarded, PathType::Internal, PathType::Tunnel][index % 3] as i32,
        nat: [NatType::None, NatType::Snat, NatType::Dnat, NatType::Both][index % 4] as i32,
        source_segment: format!("src-{}", index % 7),
        destination_segment: format!("dst-{}", index % 5),
        policy_flow_id: format!("flow-{index:05}"),
    }
}

#[test]
fn zero_values_nat_and_lifecycle_match_ordinary_batch() {
    let mut flows = vec![
        FlowDelta::default(),
        FlowDelta {
            ip_version: 0,
            protocol: 0,
            client_ip: Vec::new(),
            client_port: 0,
            remote_ip: Vec::new(),
            remote_port: 0,
            direction: 0,
            upload_bytes: 0,
            download_bytes: 0,
            packets: 0,
            first_seen_unix_ms: 0,
            last_seen_unix_ms: 0,
            tcp_flags: 0,
            lifecycle: 0,
            client_mac: Vec::new(),
            protocol_hint: String::new(),
            scope: 0,
            path_type: 0,
            nat: 0,
            source_segment: String::new(),
            destination_segment: String::new(),
            policy_flow_id: String::new(),
        },
    ];
    for (index, nat) in [
        NatType::Unspecified,
        NatType::None,
        NatType::Snat,
        NatType::Dnat,
        NatType::Both,
        NatType::Unknown,
    ]
    .into_iter()
    .enumerate()
    {
        let index_u64 = u64::try_from(index).unwrap();
        flows.push(FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 10],
            client_port: 50_000 + u32::try_from(index).unwrap(),
            remote_ip: vec![198, 51, 100, 20],
            remote_port: 443,
            direction: 1,
            upload_bytes: 11 + index_u64,
            download_bytes: 22 + index_u64,
            packets: 3 + index_u64,
            first_seen_unix_ms: 1_700_000_000_000 + index_u64,
            last_seen_unix_ms: 1_700_000_001_000 + index_u64,
            tcp_flags: 0x12,
            lifecycle: FlowLifecycle::Active as i32,
            client_mac: vec![2, 0, 0, 0, 0, 20],
            protocol_hint: String::new(),
            scope: FlowScope::Internet as i32,
            path_type: PathType::Forwarded as i32,
            nat: nat as i32,
            source_segment: "lan".to_owned(),
            destination_segment: "wan".to_owned(),
            policy_flow_id: format!("nat-{index}"),
        });
    }
    for (index, lifecycle) in [
        FlowLifecycle::Unspecified,
        FlowLifecycle::Active,
        FlowLifecycle::Idle,
        FlowLifecycle::Ended,
    ]
    .into_iter()
    .enumerate()
    {
        let index_u64 = u64::try_from(index).unwrap();
        flows.push(FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 11],
            client_port: 50_100,
            remote_ip: vec![198, 51, 100, 21],
            remote_port: 443,
            direction: 1,
            lifecycle: lifecycle as i32,
            first_seen_unix_ms: 1_700_000_000_000 + index_u64,
            last_seen_unix_ms: 1_700_000_100_000 + index_u64,
            client_mac: vec![2, 0, 0, 0, 0, 21],
            scope: FlowScope::Internet as i32,
            path_type: PathType::Forwarded as i32,
            nat: NatType::None as i32,
            policy_flow_id: format!("lifecycle-{index}"),
            ..FlowDelta::default()
        });
    }

    let collected = collect_flows(&flows);
    let (expected_bytes, expected_packets) = saturating_totals(&flows);
    assert_eq!(collected.bytes(), expected_bytes);
    assert_eq!(collected.packets(), expected_packets);
    let envelope = base_envelope();
    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        assert_matches_telemetry_batch(&collected, &flows, &envelope, threshold, encoding);
    }
}

#[test]
fn empty_flows_match_ordinary_batch() {
    let collected = TelemetryFlows::default();
    assert_eq!(collected.count(), 0);
    assert_eq!(collected.bytes(), 0);
    assert_eq!(collected.packets(), 0);
    assert_eq!(collected.encoded_len(), 0);
    let envelope = base_envelope();
    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        assert_matches_telemetry_batch(&collected, &[], &envelope, threshold, encoding);
    }
}

#[test]
fn ten_thousand_flows_preserve_fields_order_and_length() {
    let flows: Vec<_> = (0..10_000).map(synthetic_flow).collect();
    let collected = collect_flows(&flows);
    let (expected_bytes, expected_packets) = saturating_totals(&flows);
    assert_eq!(collected.count(), 10_000);
    assert_eq!(collected.bytes(), expected_bytes);
    assert_eq!(collected.packets(), expected_packets);

    let envelope = base_envelope();
    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1_024, ContentEncoding::Zstd),
    ] {
        let decoded =
            assert_matches_telemetry_batch(&collected, &flows, &envelope, threshold, encoding);
        assert_eq!(decoded.flows.len(), 10_000);
        assert_eq!(decoded.flows.first(), flows.first());
        assert_eq!(decoded.flows.last(), flows.last());
        for (index, flow) in decoded.flows.iter().enumerate() {
            assert_eq!(flow.policy_flow_id, format!("flow-{index:05}"));
        }
    }
}

#[test]
fn saturated_flow_counters_keep_original_wire_values() {
    let flows = vec![
        FlowDelta {
            upload_bytes: u64::MAX - 5,
            download_bytes: 10,
            packets: u64::MAX - 2,
            policy_flow_id: "saturating-1".to_owned(),
            ..FlowDelta::default()
        },
        FlowDelta {
            upload_bytes: 100,
            download_bytes: 200,
            packets: 10,
            policy_flow_id: "saturating-2".to_owned(),
            ..FlowDelta::default()
        },
        FlowDelta::default(),
    ];
    let collected = collect_flows(&flows);
    assert_eq!(collected.count(), 3);
    assert_eq!(collected.bytes(), u64::MAX);
    assert_eq!(collected.packets(), u64::MAX);
    assert_eq!(collected.encoded_len(), {
        let flows_only = TelemetryBatch {
            flows: flows.clone(),
            ..TelemetryBatch::default()
        };
        flows_only.encoded_len()
    });

    let envelope = base_envelope();
    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        let decoded =
            assert_matches_telemetry_batch(&collected, &flows, &envelope, threshold, encoding);
        assert_eq!(decoded.flows[0].upload_bytes, u64::MAX - 5);
        assert_eq!(decoded.flows[0].download_bytes, 10);
        assert_eq!(decoded.flows[0].packets, u64::MAX - 2);
        assert_eq!(decoded.flows[1].upload_bytes, 100);
        assert_eq!(decoded.flows[1].download_bytes, 200);
        assert_eq!(decoded.flows[1].packets, 10);
    }
}

#[test]
fn repeated_encoding_handles_changed_credentials_and_probe_results() {
    let flows: Vec<_> = (0..4).map(synthetic_flow).collect();
    let collected = collect_flows(&flows);
    let original_counts = (collected.count(), collected.bytes(), collected.packets());
    let original_encoded_len = collected.encoded_len();

    let first_envelope = base_envelope();
    let probe_results = vec![
        ProbeResult {
            request_id: "probe-1".to_owned(),
            observed_at_unix_ms: 1_700_000_000_123,
            outcome: Some(Outcome::Favicon(FaviconProbeResult {
                target_ip: vec![203, 0, 113, 10],
                port: 443,
                sha256: vec![vec![0xaa; 32], vec![0xbb; 32]],
            })),
            status: "ok".to_owned(),
        },
        ProbeResult {
            request_id: "probe-2".to_owned(),
            observed_at_unix_ms: 1_700_000_000_456,
            outcome: None,
            status: "unsupported".to_owned(),
        },
    ];
    let second_envelope = TelemetryBatch {
        gateway_id: "gateway-b".to_owned(),
        boot_id: "boot-b".to_owned(),
        sequence: 42,
        sent_at: 1_700_000_005_000,
        agent_version: "9.9.9".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        probe_results: probe_results.clone(),
        ..TelemetryBatch::default()
    };

    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        let first = collected.encode(&first_envelope, threshold).unwrap();
        let second = collected.encode(&second_envelope, threshold).unwrap();
        let repeated = collected.encode(&first_envelope, threshold).unwrap();
        assert_eq!(repeated, first);
        assert_eq!(
            (
                collected.count(),
                collected.bytes(),
                collected.packets(),
                collected.encoded_len(),
            ),
            (
                original_counts.0,
                original_counts.1,
                original_counts.2,
                original_encoded_len,
            )
        );

        let first_decoded = decode_telemetry_batch(&first.body, first.encoding).unwrap();
        assert_eq!(first_decoded.gateway_id, "gateway-a");
        assert_eq!(first_decoded.boot_id, "boot-1");
        assert_eq!(first_decoded.sequence, 7);
        assert!(first_decoded.probe_results.is_empty());
        assert_eq!(first_decoded.flows, flows);

        let second_decoded = decode_telemetry_batch(&second.body, second.encoding).unwrap();
        assert_eq!(second_decoded.gateway_id, "gateway-b");
        assert_eq!(second_decoded.boot_id, "boot-b");
        assert_eq!(second_decoded.sequence, 42);
        assert_eq!(second_decoded.sent_at, second_envelope.sent_at);
        assert_eq!(second_decoded.agent_version, "9.9.9");
        assert_eq!(second_decoded.protocol_version, PROTOCOL_VERSION);
        assert_eq!(second_decoded.probe_results.len(), probe_results.len());
        for (actual, expected) in second_decoded.probe_results.iter().zip(&probe_results) {
            assert_probe_result_fields_eq(actual, expected);
        }
        assert_eq!(second_decoded.flows, flows);

        assert_matches_telemetry_batch(&collected, &flows, &second_envelope, threshold, encoding);
    }

    let full = TelemetryBatch {
        flows: flows.clone(),
        ..first_envelope.clone()
    };
    let protobuf_len = full.encoded_len();
    let identity = collected.encode(&first_envelope, protobuf_len + 1).unwrap();
    assert_eq!(identity.encoding, ContentEncoding::Identity);
    assert_eq!(identity.body.len(), protobuf_len);
    let compressed = collected.encode(&first_envelope, protobuf_len).unwrap();
    assert_eq!(compressed.encoding, ContentEncoding::Zstd);
    assert_eq!(
        decode_telemetry_batch(&compressed.body, compressed.encoding).unwrap(),
        full
    );
    assert_eq!(
        decode_telemetry_batch(&identity.body, identity.encoding).unwrap(),
        full
    );
}
