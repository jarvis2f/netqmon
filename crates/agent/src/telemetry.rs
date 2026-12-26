use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use netqmon_protocol::v1::{
    DeviceObservation as WireDeviceObservation, DhcpMetadata as WireDhcpMetadata,
    Direction as WireDirection, DnsObservation as WireDnsObservation,
    DnsRecordType as WireDnsRecordType, FlowDelta as WireFlowDelta, FlowLifecycle,
    FlowScope as WireFlowScope, NatType as WireNatType, PathType as WirePathType, TelemetryBatch,
};
use netqmon_protocol::{PROTOCOL_VERSION, TelemetryFlows};
use prost::Message as _;

use crate::device::DeviceObservation;
use crate::dns_observation::{DnsObservation, DnsRecordType};
use crate::flow::FlowDelta;
use crate::identity::MacAddress;
use crate::normalization::{Direction, FlowScope, NatInfo, NormalizedFlow, PathType};

pub(super) fn flow_delta(
    delta: &FlowDelta,
    flow: &NormalizedFlow,
    client_mac: Option<MacAddress>,
    boot_epoch_ms: u64,
) -> WireFlowDelta {
    let (upload_bytes, download_bytes) = match flow.direction {
        Direction::Download => (0, delta.bytes),
        Direction::Upload | Direction::Internal | Direction::Unknown => (delta.bytes, 0),
    };
    WireFlowDelta {
        ip_version: u32::from(delta.key.ip_version),
        protocol: u32::from(delta.key.protocol),
        client_ip: ip_bytes(flow.client_addr),
        client_port: u32::from(flow.client_port),
        remote_ip: ip_bytes(flow.remote_addr),
        remote_port: u32::from(flow.remote_port),
        direction: wire_direction(flow.direction) as i32,
        upload_bytes,
        download_bytes,
        packets: delta.packets,
        first_seen_unix_ms: boot_epoch_ms.saturating_add(delta.counters.first_seen_ns / 1_000_000),
        last_seen_unix_ms: boot_epoch_ms.saturating_add(delta.counters.last_seen_ns / 1_000_000),
        tcp_flags: u32::try_from(delta.counters.tcp_flags).unwrap_or(u32::MAX),
        lifecycle: FlowLifecycle::Active as i32,
        client_mac: client_mac.map_or_else(Vec::new, |mac| mac.octets().to_vec()),
        protocol_hint: String::new(),
        scope: wire_scope(flow.scope) as i32,
        path_type: wire_path_type(flow.path_type) as i32,
        nat: wire_nat(flow.nat) as i32,
        source_segment: flow
            .source_segment
            .map_or_else(String::new, |value| value.to_string()),
        destination_segment: flow
            .destination_segment
            .map_or_else(String::new, |value| value.to_string()),
        policy_flow_id: delta.policy_flow_id.clone().unwrap_or_default(),
    }
}

pub(super) fn lifecycle_delta(
    flow: &NormalizedFlow,
    client_mac: Option<MacAddress>,
    protocol: u8,
    lifecycle: FlowLifecycle,
    boot_epoch_ms: u64,
    first_seen_ns: u64,
    observed_at_ms: u64,
    policy_flow_id: Option<&str>,
) -> WireFlowDelta {
    WireFlowDelta {
        ip_version: if flow.client_addr.is_ipv4() { 4 } else { 6 },
        protocol: u32::from(protocol),
        client_ip: ip_bytes(flow.client_addr),
        client_port: u32::from(flow.client_port),
        remote_ip: ip_bytes(flow.remote_addr),
        remote_port: u32::from(flow.remote_port),
        direction: wire_direction(flow.direction) as i32,
        first_seen_unix_ms: boot_epoch_ms.saturating_add(first_seen_ns / 1_000_000),
        last_seen_unix_ms: observed_at_ms,
        lifecycle: lifecycle as i32,
        client_mac: client_mac.map_or_else(Vec::new, |mac| mac.octets().to_vec()),
        scope: wire_scope(flow.scope) as i32,
        path_type: wire_path_type(flow.path_type) as i32,
        nat: wire_nat(flow.nat) as i32,
        source_segment: flow
            .source_segment
            .map_or_else(String::new, |value| value.to_string()),
        destination_segment: flow
            .destination_segment
            .map_or_else(String::new, |value| value.to_string()),
        policy_flow_id: policy_flow_id.unwrap_or_default().to_owned(),
        ..WireFlowDelta::default()
    }
}

pub(super) fn dns(observation: DnsObservation) -> WireDnsObservation {
    WireDnsObservation {
        client_ip: ip_bytes(observation.client_addr),
        domain: observation.domain,
        answer_ip: ip_bytes(observation.answer_ip),
        record_type: match observation.record_type {
            DnsRecordType::A => WireDnsRecordType::A,
            DnsRecordType::Aaaa => WireDnsRecordType::Aaaa,
        } as i32,
        ttl_seconds: observation.ttl,
        observed_at_unix_ms: unix_ms(observation.observed_at),
    }
}

pub(super) fn device(observation: DeviceObservation) -> WireDeviceObservation {
    WireDeviceObservation {
        mac: observation.mac.octets().to_vec(),
        ip: ip_bytes(observation.ip),
        hostname: observation.hostname.unwrap_or_default(),
        last_seen_unix_ms: unix_ms(observation.last_seen),
        dhcp: observation.dhcp.map(|dhcp| WireDhcpMetadata {
            parameter_request_list: dhcp
                .parameter_request_list
                .into_iter()
                .map(u32::from)
                .collect(),
            vendor_class: dhcp.vendor_class.unwrap_or_default(),
            client_identifier: dhcp.client_identifier,
        }),
    }
}

pub(super) fn ip_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

pub(super) fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |duration| {
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    })
}

fn wire_direction(direction: Direction) -> WireDirection {
    match direction {
        Direction::Upload => WireDirection::Upload,
        Direction::Download => WireDirection::Download,
        Direction::Internal | Direction::Unknown => WireDirection::Unspecified,
    }
}

fn wire_scope(scope: FlowScope) -> WireFlowScope {
    match scope {
        FlowScope::Client => WireFlowScope::Internet,
        FlowScope::Internal => WireFlowScope::Internal,
        FlowScope::Tunnel => WireFlowScope::Tunnel,
        FlowScope::Unknown | FlowScope::RouterLocal | FlowScope::Ignored => WireFlowScope::Unknown,
    }
}

fn wire_path_type(path_type: PathType) -> WirePathType {
    match path_type {
        PathType::Forwarded => WirePathType::Forwarded,
        PathType::Internal => WirePathType::Internal,
        PathType::Tunnel => WirePathType::Tunnel,
        PathType::Unknown | PathType::RouterLocal => WirePathType::Unknown,
    }
}

fn wire_nat(nat: NatInfo) -> WireNatType {
    match (nat.source_nat, nat.destination_nat) {
        (false, false) => WireNatType::None,
        (true, false) => WireNatType::Snat,
        (false, true) => WireNatType::Dnat,
        (true, true) => WireNatType::Both,
    }
}

/// Maximum flow deltas carried by one telemetry batch.
///
/// The Collector rejects batches above its own 10,000-flow limit with HTTP
/// 413, and the agent cannot know how many flows a poll will change. Splitting
/// at half that limit leaves headroom for a burst and stops one oversized poll
/// from wedging the sender behind a batch the Collector will never accept.
pub(super) const MAX_FLOWS_PER_TELEMETRY_BATCH: usize = 5_000;

/// Maximum device discovery observations carried by one telemetry batch.
/// Mirrors half of the Collector's 10,000-observation limit.
pub(super) const MAX_DISCOVERY_OBSERVATIONS_PER_TELEMETRY_BATCH: usize = 5_000;

/// Target uncompressed protobuf size per telemetry batch. Staying at or below
/// 1 MiB keeps even incompressible batches safely under the Collector's 2 MiB
/// HTTP body limit and 16 MiB decoded limit.
pub(super) const MAX_UNCOMPRESSED_BATCH_BYTES: usize = 1024 * 1024;

/// Accumulates flow deltas into chunks that each stay under the per-batch flow
/// count and byte limits, without retaining per-flow heap allocations.
pub(crate) struct PendingFlows {
    limit: usize,
    max_bytes: usize,
    pending: TelemetryFlows,
    full: VecDeque<TelemetryFlows>,
}

impl Default for PendingFlows {
    fn default() -> Self {
        Self::with_limits(MAX_FLOWS_PER_TELEMETRY_BATCH, MAX_UNCOMPRESSED_BATCH_BYTES)
    }
}

impl PendingFlows {
    #[cfg(test)]
    fn with_limit(limit: usize) -> Self {
        Self::with_limits(limit, MAX_UNCOMPRESSED_BATCH_BYTES)
    }

    pub(crate) fn with_limits(limit: usize, max_bytes: usize) -> Self {
        Self {
            limit: limit.max(1),
            max_bytes: max_bytes.max(1),
            pending: TelemetryFlows::default(),
            full: VecDeque::new(),
        }
    }

    pub(crate) fn push(&mut self, flow: WireFlowDelta) {
        let count = usize::try_from(self.pending.count()).unwrap_or(usize::MAX);
        if count >= self.limit || (count > 0 && self.pending.encoded_len() >= self.max_bytes) {
            self.full.push_back(std::mem::take(&mut self.pending));
        }
        self.pending.push(flow);
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.full.iter().fold(self.pending.bytes(), |total, chunk| {
            total.saturating_add(chunk.bytes())
        })
    }

    pub(crate) fn packets(&self) -> u64 {
        self.full
            .iter()
            .fold(self.pending.packets(), |total, chunk| {
                total.saturating_add(chunk.packets())
            })
    }

    /// Drains the accumulated flows as batches in send order. Always yields at
    /// least one (possibly empty) batch so heartbeat metadata keeps flowing.
    pub(crate) fn take_batches(&mut self) -> Vec<TelemetryFlows> {
        let mut batches: Vec<TelemetryFlows> = self.full.drain(..).collect();
        let pending = std::mem::take(&mut self.pending);
        if pending.count() > 0 || batches.is_empty() {
            batches.push(pending);
        }
        batches
    }
}

/// Envelope for a flow-only overflow batch. The first batch of a report cycle
/// carries health, DNS and device observations; the rest carry flows only.
pub(super) fn flow_batch(sent_at: u64) -> TelemetryBatch {
    TelemetryBatch {
        sent_at,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
        ..TelemetryBatch::default()
    }
}

/// Splits a report cycle's envelope and flow chunks into batches that respect
/// the per-batch discovery observation limit and uncompressed byte target.
pub(super) fn split_report_cycle(
    first_envelope: TelemetryBatch,
    flow_chunks: Vec<TelemetryFlows>,
    max_bytes: usize,
) -> Vec<(TelemetryBatch, TelemetryFlows)> {
    split_report_cycle_with_limits(
        first_envelope,
        flow_chunks,
        MAX_DISCOVERY_OBSERVATIONS_PER_TELEMETRY_BATCH,
        max_bytes,
    )
}

fn split_report_cycle_with_limits(
    mut first_envelope: TelemetryBatch,
    flow_chunks: Vec<TelemetryFlows>,
    max_discovery: usize,
    max_bytes: usize,
) -> Vec<(TelemetryBatch, TelemetryFlows)> {
    let max_discovery = max_discovery.max(1);
    let max_bytes = max_bytes.max(1);
    let sent_at = first_envelope.sent_at;
    let first_flows_len = flow_chunks.first().map_or(0, TelemetryFlows::encoded_len);
    if first_envelope.device_discovery_observations.len() <= max_discovery
        && first_envelope.encoded_len().saturating_add(first_flows_len) <= max_bytes
    {
        let mut iter = flow_chunks.into_iter();
        let first_flows = iter.next().unwrap_or_default();
        let mut batches = Vec::with_capacity(1 + iter.len());
        batches.push((first_envelope, first_flows));
        for flows in iter {
            batches.push((flow_batch(sent_at), flows));
        }
        return batches;
    }

    let dns_observations = std::mem::take(&mut first_envelope.dns_observations);
    let device_observations = std::mem::take(&mut first_envelope.device_observations);
    let discovery_observations = std::mem::take(&mut first_envelope.device_discovery_observations);

    let mut out = Vec::new();
    let mut current = first_envelope;
    let mut current_bytes = current.encoded_len();

    let has_payload = |batch: &TelemetryBatch| {
        batch.health.is_some()
            || !batch.dns_observations.is_empty()
            || !batch.device_observations.is_empty()
            || !batch.device_discovery_observations.is_empty()
            || !batch.probe_results.is_empty()
    };

    for item in dns_observations {
        let item_bytes = item.encoded_len().saturating_add(4);
        if has_payload(&current) && current_bytes.saturating_add(item_bytes) > max_bytes {
            out.push((current, TelemetryFlows::default()));
            current = flow_batch(sent_at);
            current_bytes = current.encoded_len();
        }
        current_bytes = current_bytes.saturating_add(item_bytes);
        current.dns_observations.push(item);
    }

    for item in device_observations {
        let item_bytes = item.encoded_len().saturating_add(4);
        if has_payload(&current) && current_bytes.saturating_add(item_bytes) > max_bytes {
            out.push((current, TelemetryFlows::default()));
            current = flow_batch(sent_at);
            current_bytes = current.encoded_len();
        }
        current_bytes = current_bytes.saturating_add(item_bytes);
        current.device_observations.push(item);
    }

    for item in discovery_observations {
        let item_bytes = item.encoded_len().saturating_add(4);
        let over_count = current.device_discovery_observations.len() >= max_discovery;
        let over_bytes =
            has_payload(&current) && current_bytes.saturating_add(item_bytes) > max_bytes;
        if over_count || over_bytes {
            out.push((current, TelemetryFlows::default()));
            current = flow_batch(sent_at);
            current_bytes = current.encoded_len();
        }
        current_bytes = current_bytes.saturating_add(item_bytes);
        current.device_discovery_observations.push(item);
    }

    let mut flow_iter = flow_chunks.into_iter().peekable();
    if let Some(first_flows) = flow_iter.peek()
        && current
            .encoded_len()
            .saturating_add(first_flows.encoded_len())
            <= max_bytes
    {
        let flows = flow_iter.next().expect("peeked flow chunk");
        out.push((current, flows));
    } else {
        out.push((current, TelemetryFlows::default()));
    }

    for flows in flow_iter {
        if flows.count() > 0 {
            out.push((flow_batch(sent_at), flows));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use crate::dhcp::DhcpMetadata;
    use crate::flow::{FlowCounters, FlowKey};
    use crate::normalization::FlowScope;

    use super::*;

    #[test]
    fn pending_flows_splits_at_the_batch_limit_and_preserves_totals() {
        let mut pending = PendingFlows::with_limit(2);
        for _ in 0..5 {
            pending.push(WireFlowDelta {
                upload_bytes: 10,
                download_bytes: 20,
                packets: 3,
                ..WireFlowDelta::default()
            });
        }
        assert_eq!(pending.bytes(), 150);
        assert_eq!(pending.packets(), 15);

        let batches = pending.take_batches();
        let counts: Vec<u64> = batches.iter().map(TelemetryFlows::count).collect();
        assert_eq!(counts, [2, 2, 1]);
        assert_eq!(batches.iter().map(TelemetryFlows::bytes).sum::<u64>(), 150);
        assert_eq!(batches.iter().map(TelemetryFlows::packets).sum::<u64>(), 15);

        // The cycle has been drained; the next one starts with one empty batch.
        let next = pending.take_batches();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].count(), 0);
    }

    #[test]
    fn pending_flows_does_not_add_an_empty_tail_for_exact_multiples() {
        let mut pending = PendingFlows::with_limit(2);
        for _ in 0..4 {
            pending.push(WireFlowDelta::default());
        }
        let batches = pending.take_batches();
        let counts: Vec<u64> = batches.iter().map(TelemetryFlows::count).collect();
        assert_eq!(counts, [2, 2]);
    }

    #[test]
    fn flow_only_batch_carries_valid_metadata() {
        let mut batch = flow_batch(1_700_000_000_000);
        batch.gateway_id = "gateway".into();
        batch.boot_id = "boot".into();
        batch.sequence = 1;
        netqmon_protocol::validate_batch_metadata(&batch).unwrap();
        assert!(batch.dns_observations.is_empty());
        assert!(batch.device_observations.is_empty());
        assert!(batch.health.is_none());
    }

    #[test]
    fn maps_download_delta_and_monotonic_timestamps() {
        let delta = FlowDelta {
            key: FlowKey {
                ip_version: 4,
                protocol: 6,
                direction: 0,
                hook: 1,
                ifindex: 1,
                source_address: [0; 16],
                destination_address: [0; 16],
                source_port: 443,
                destination_port: 50_000,
            },
            policy_flow_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            packets: 3,
            bytes: 512,
            counters: FlowCounters {
                first_seen_ns: 2_000_000,
                last_seen_ns: 3_000_000,
                tcp_flags: 0x12,
                ..FlowCounters::default()
            },
        };
        let normalized = NormalizedFlow {
            client_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            client_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            remote_port: 443,
            direction: Direction::Download,
            scope: FlowScope::Client,
            source_segment: None,
            destination_segment: None,
            path_type: crate::normalization::PathType::Forwarded,
            nat: crate::normalization::NatInfo::default(),
        };

        let wire = flow_delta(&delta, &normalized, None, 1_700_000_000_000);
        assert_eq!((wire.upload_bytes, wire.download_bytes), (0, 512));
        assert_eq!(wire.first_seen_unix_ms, 1_700_000_000_002);
        assert_eq!(wire.last_seen_unix_ms, 1_700_000_000_003);
        assert_eq!(wire.direction, WireDirection::Download as i32);
        assert!(wire.protocol_hint.is_empty());
    }

    #[test]
    fn lifecycle_events_carry_the_same_first_seen_as_flow_deltas() {
        let delta = FlowDelta {
            key: FlowKey {
                ip_version: 4,
                protocol: 6,
                direction: 0,
                hook: 1,
                ifindex: 1,
                source_address: [0; 16],
                destination_address: [0; 16],
                source_port: 443,
                destination_port: 50_000,
            },
            policy_flow_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            packets: 3,
            bytes: 512,
            counters: FlowCounters {
                first_seen_ns: 2_000_000,
                last_seen_ns: 3_000_000,
                tcp_flags: 0x12,
                ..FlowCounters::default()
            },
        };
        let normalized = NormalizedFlow {
            client_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            client_port: 50_000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            remote_port: 443,
            direction: Direction::Download,
            scope: FlowScope::Client,
            source_segment: None,
            destination_segment: None,
            path_type: crate::normalization::PathType::Forwarded,
            nat: crate::normalization::NatInfo::default(),
        };
        let boot_epoch_ms = 1_700_000_000_000;
        let observed_at_ms = 1_700_000_100_000;

        let flow_wire = flow_delta(&delta, &normalized, None, boot_epoch_ms);
        for lifecycle in [
            FlowLifecycle::Active,
            FlowLifecycle::Idle,
            FlowLifecycle::Ended,
        ] {
            let lifecycle_wire = lifecycle_delta(
                &normalized,
                None,
                delta.key.protocol,
                lifecycle,
                boot_epoch_ms,
                delta.counters.first_seen_ns,
                observed_at_ms,
                delta.policy_flow_id.as_deref(),
            );
            assert_eq!(
                lifecycle_wire.first_seen_unix_ms, flow_wire.first_seen_unix_ms,
                "lifecycle {lifecycle:?} must reuse the flow first_seen"
            );
            assert_eq!(lifecycle_wire.first_seen_unix_ms, 1_700_000_000_002);
            assert_eq!(lifecycle_wire.last_seen_unix_ms, observed_at_ms);
        }
    }

    #[test]
    fn maps_dhcp_metadata_into_device_observations() {
        let wire = device(DeviceObservation {
            mac: "02:00:00:00:00:20".parse().unwrap(),
            ip: "192.0.2.20".parse().unwrap(),
            hostname: Some("phone".to_owned()),
            dhcp: Some(DhcpMetadata {
                parameter_request_list: vec![1, 3, 6, 252],
                vendor_class: Some("android-dhcp-13".to_owned()),
                client_identifier: vec![1, 2, 0, 0, 0, 20],
            }),
            last_seen: UNIX_EPOCH + Duration::from_secs(1),
        });

        let dhcp = wire.dhcp.expect("DHCP metadata should be present");
        assert_eq!(dhcp.parameter_request_list, vec![1, 3, 6, 252]);
        assert_eq!(dhcp.vendor_class, "android-dhcp-13");
        assert_eq!(dhcp.client_identifier, vec![1, 2, 0, 0, 0, 20]);
    }

    #[test]
    fn pending_flows_splits_when_encoded_bytes_exceed_limit() {
        let mut pending = PendingFlows::with_limits(100, 128);
        for index in 0..8u32 {
            pending.push(WireFlowDelta {
                client_ip: vec![192, 0, 2, 10],
                remote_ip: vec![198, 51, 100, 20],
                client_port: 10_000 + index,
                remote_port: 443,
                upload_bytes: 100,
                download_bytes: 200,
                packets: 5,
                policy_flow_id: "0123456789abcdef0123456789abcdef".to_owned(),
                ..WireFlowDelta::default()
            });
        }
        let batches = pending.take_batches();
        assert!(
            batches.len() > 1,
            "byte-bounded PendingFlows must split even below flow count limit"
        );
        assert_eq!(batches.iter().map(TelemetryFlows::count).sum::<u64>(), 8);
        assert_eq!(
            batches.iter().map(TelemetryFlows::bytes).sum::<u64>(),
            8 * 300
        );
        assert_eq!(
            batches.iter().map(TelemetryFlows::packets).sum::<u64>(),
            8 * 5
        );
    }

    #[test]
    fn split_report_cycle_splits_discovery_count_and_oversized_observations() {
        use netqmon_protocol::v1::{AgentHealth, DeviceDiscoveryObservation};

        let mut envelope = flow_batch(1_700_000_000_000);
        envelope.health = Some(AgentHealth {
            observed_at_unix_ms: 1_700_000_000_000,
            uptime_seconds: 42,
            ..AgentHealth::default()
        });
        for i in 0..7u8 {
            envelope.dns_observations.push(WireDnsObservation {
                client_ip: vec![192, 0, 2, i + 1],
                domain: format!("service-{i}.example.test"),
                answer_ip: vec![198, 51, 100, i + 1],
                record_type: WireDnsRecordType::A as i32,
                ttl_seconds: 60,
                observed_at_unix_ms: 1_700_000_000_000,
            });
            envelope
                .device_discovery_observations
                .push(DeviceDiscoveryObservation {
                    mac: vec![0, 1, 2, 3, 4, i],
                    ip: vec![192, 0, 2, i + 1],
                    protocol: "mdns".to_owned(),
                    service: format!("_svc{i}._tcp.local"),
                    hostname: format!("host-{i}.local"),
                    observed_at_unix_ms: 1_700_000_000_000,
                    ..DeviceDiscoveryObservation::default()
                });
        }

        let mut pending = PendingFlows::with_limits(10, 256);
        for i in 0..3u32 {
            pending.push(WireFlowDelta {
                upload_bytes: 10,
                download_bytes: 20,
                packets: 1,
                client_port: 20_000 + i,
                ..WireFlowDelta::default()
            });
        }

        let batches = split_report_cycle_with_limits(envelope, pending.take_batches(), 3, 220);
        assert!(batches.len() >= 3, "expected split into multiple batches");
        assert!(batches[0].0.health.is_some(), "first batch keeps health");
        assert!(batches[1..].iter().all(|(b, _)| b.health.is_none()));
        assert!(
            batches
                .iter()
                .all(|(b, _)| b.device_discovery_observations.len() <= 3),
            "no batch may exceed max_discovery"
        );
        let total_dns: usize = batches.iter().map(|(b, _)| b.dns_observations.len()).sum();
        let total_discovery: usize = batches
            .iter()
            .map(|(b, _)| b.device_discovery_observations.len())
            .sum();
        let total_flows: u64 = batches.iter().map(|(_, f)| f.count()).sum();
        assert_eq!(total_dns, 7);
        assert_eq!(total_discovery, 7);
        assert_eq!(total_flows, 3);
    }
}
