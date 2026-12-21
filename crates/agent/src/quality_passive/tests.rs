use super::event::Event;
use super::retransmission::Ranges;
use super::{
    Identity, SECOND, STATE, State, apply_mode, lock_test_state, set_handshake_timeout, set_mode,
};
use crate::conntrack::{ConntrackContext, FlowTuple};
use crate::flow::FlowKey;
use crate::normalization::Direction;
use crate::topology::{NetworkPrefix, NetworkSegment, SegmentRole, SegmentSource, TopologyContext};
use std::net::{IpAddr, Ipv4Addr};

const MS: u64 = 1_000_000;
const CLIENT: &str = "192.168.2.100";
const ROUTER: &str = "192.168.2.8";
const SERVER: &str = "198.51.100.53";

#[derive(Clone)]
struct WireEvent {
    time: u64,
    first: u64,
    key: FlowKey,
    generation: u32,
    seq: u32,
    ack: u32,
    bytes: u32,
    question: u32,
    tx: u16,
    flags: u8,
    detail: u8,
    reserved: u32,
}

impl WireEvent {
    fn new(key: FlowKey, time: u64) -> Self {
        Self {
            time,
            first: 900,
            key,
            generation: 1,
            seq: 0,
            ack: 0,
            bytes: 0,
            question: 0,
            tx: 0,
            flags: 0,
            detail: 0,
            reserved: 0,
        }
    }

    fn encode(&self) -> [u8; 88] {
        let mut bytes = [0u8; 88];
        bytes[..8].copy_from_slice(&self.time.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.first.to_ne_bytes());
        bytes[16..60].copy_from_slice(&self.key.bpf_key_bytes());
        bytes[60..64].copy_from_slice(&self.generation.to_ne_bytes());
        bytes[64..68].copy_from_slice(&self.seq.to_ne_bytes());
        bytes[68..72].copy_from_slice(&self.ack.to_ne_bytes());
        bytes[72..76].copy_from_slice(&self.bytes.to_ne_bytes());
        bytes[76..80].copy_from_slice(&self.question.to_ne_bytes());
        bytes[80..82].copy_from_slice(&self.tx.to_ne_bytes());
        bytes[82] = self.flags;
        bytes[83] = self.detail;
        bytes[84..88].copy_from_slice(&self.reserved.to_ne_bytes());
        bytes
    }

    fn event(&self) -> Event {
        Event::decode(&self.encode()).expect("synthesized event must satisfy the ABI")
    }
}

fn ipv4_key(
    source: &str,
    source_port: u16,
    destination: &str,
    destination_port: u16,
    protocol: u8,
    hook: u8,
) -> FlowKey {
    let source: Ipv4Addr = source.parse().expect("source IPv4");
    let destination: Ipv4Addr = destination.parse().expect("destination IPv4");
    let mut source_address = [0; 16];
    let mut destination_address = [0; 16];
    source_address[..4].copy_from_slice(&source.octets());
    destination_address[..4].copy_from_slice(&destination.octets());
    FlowKey {
        ip_version: 4,
        protocol,
        direction: 0,
        hook,
        ifindex: 1,
        source_address,
        destination_address,
        source_port,
        destination_port,
    }
}

fn client_key(protocol: u8, source_port: u16, destination_port: u16) -> FlowKey {
    ipv4_key(CLIENT, source_port, SERVER, destination_port, protocol, 1)
}

fn server_key(protocol: u8, source_port: u16, destination_port: u16) -> FlowKey {
    ipv4_key(SERVER, source_port, CLIENT, destination_port, protocol, 1)
}

fn tcp_event(
    key: FlowKey,
    time: u64,
    flags: u8,
    seq: u32,
    ack: u32,
    bytes: u32,
    detail: u8,
) -> Event {
    let mut wire = WireEvent::new(key, time);
    wire.flags = flags;
    wire.seq = seq;
    wire.ack = ack;
    wire.bytes = bytes;
    wire.detail = detail;
    wire.event()
}

fn dns_event(key: FlowKey, time: u64, flags: u8, tx: u16, question: u32) -> Event {
    let mut wire = WireEvent::new(key, time);
    wire.flags = flags;
    wire.tx = tx;
    wire.question = question;
    wire.event()
}

fn lan_prefix() -> NetworkPrefix {
    NetworkPrefix::new("192.168.2.0".parse().expect("network"), 24).expect("prefix")
}

fn tcp_tuple(client_port: u16) -> FlowTuple {
    FlowTuple {
        protocol: 6,
        source: CLIENT.parse::<IpAddr>().expect("client"),
        source_port: client_port,
        destination: SERVER.parse::<IpAddr>().expect("server"),
        destination_port: 443,
    }
}

fn dns_tuple(client_port: u16) -> FlowTuple {
    FlowTuple {
        protocol: 17,
        source: CLIENT.parse::<IpAddr>().expect("client"),
        source_port: client_port,
        destination: SERVER.parse::<IpAddr>().expect("server"),
        destination_port: 53,
    }
}

fn identity(
    quality_flow_id: [u8; 16],
    original: FlowTuple,
    segment: Option<NetworkPrefix>,
    direction: Direction,
) -> Identity {
    Identity {
        quality_flow_id,
        original,
        nat: None,
        segment,
        ifindex: 1,
        direction,
        client_to_router: false,
        generation: 1,
        first_seen_ns: 900,
    }
}

fn topology() -> TopologyContext {
    let mut topology = TopologyContext::default();
    topology
        .snapshot
        .local_addresses
        .push(ROUTER.parse().expect("router"));
    for (subnet, role) in [
        ("192.168.2.0/24", SegmentRole::Lan),
        ("192.168.10.0/24", SegmentRole::RoutedLan),
    ] {
        topology.snapshot.segments.push(NetworkSegment {
            subnet: subnet.parse().expect("subnet"),
            interface: None,
            role,
            source: SegmentSource::Config,
            confidence: 100,
        });
    }
    topology
}

#[test]
fn decodes_88_byte_quality_event_abi_and_rejects_invalid_events() {
    let key = FlowKey {
        ip_version: 4,
        protocol: 6,
        direction: 3,
        hook: 2,
        ifindex: 0x0102_0304,
        source_address: [192, 168, 2, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        destination_address: [198, 51, 100, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        source_port: 0x1234,
        destination_port: 0x01bb,
    };
    let wire = WireEvent {
        time: 0x1122_3344_5566_7788,
        first: 0x99aa_bbcc_ddee_ff00,
        key: key.clone(),
        generation: 0x1020_3040,
        seq: 0x5060_7080,
        ack: 0x90a0_b0c0,
        bytes: 0xd0e0_f001,
        question: 0x1234_5678,
        tx: 0x9abc,
        flags: 0x92,
        detail: 0x0f,
        reserved: 0,
    };
    let bytes = wire.encode();
    assert_eq!(bytes.len(), 88);
    assert_eq!(&bytes[60..64], &wire.generation.to_ne_bytes());
    assert_eq!(&bytes[64..68], &wire.seq.to_ne_bytes());
    assert_eq!(&bytes[68..72], &wire.ack.to_ne_bytes());
    assert_eq!(&bytes[72..76], &wire.bytes.to_ne_bytes());
    assert_eq!(&bytes[76..80], &wire.question.to_ne_bytes());
    assert_eq!(&bytes[80..82], &wire.tx.to_ne_bytes());
    assert_eq!(bytes[82], wire.flags);
    assert_eq!(bytes[83], wire.detail);
    assert_eq!(&bytes[84..88], &[0; 4]);

    let event = Event::decode(&bytes).expect("valid 88-byte event");
    assert_eq!(event.time, wire.time);
    assert_eq!(event.first, wire.first);
    assert_eq!(event.key, key);
    assert_eq!(event.generation, wire.generation);
    assert_eq!(event.seq, wire.seq);
    assert_eq!(event.ack, wire.ack);
    assert_eq!(event.bytes, wire.bytes);
    assert_eq!(event.question, wire.question);
    assert_eq!(event.tx, wire.tx);
    assert_eq!(event.flags, wire.flags);
    assert_eq!(event.detail, wire.detail);

    assert!(Event::decode(&bytes[..87]).is_none());
    let mut oversized = bytes.to_vec();
    oversized.push(0);
    assert!(Event::decode(&oversized).is_none());

    let mut reserved = wire.clone();
    reserved.reserved = 1;
    assert!(Event::decode(&reserved.encode()).is_none());

    for mutate in [
        (|event: &mut WireEvent| event.key.protocol = 1),
        (|event: &mut WireEvent| event.key.hook = 0),
        (|event: &mut WireEvent| event.key.hook = 3),
        (|event: &mut WireEvent| event.key.ip_version = 5),
    ] {
        let mut invalid = wire.clone();
        mutate(&mut invalid);
        assert!(Event::decode(&invalid.encode()).is_none());
    }

    let mut ipv6 = wire.clone();
    ipv6.key.ip_version = 6;
    ipv6.key.protocol = 17;
    ipv6.key.hook = 1;
    ipv6.key.source_address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    ipv6.key.destination_address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    assert!(Event::decode(&ipv6.encode()).is_some());
}

#[test]
fn tcp_handshake_records_synack_and_completion_latency() {
    let mut state = State::default();
    let tuple = tcp_tuple(40_000);
    let upload = identity([1; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity([2; 16], tuple, Some(lan_prefix()), Direction::Download);
    let client = client_key(6, 40_000, 443);
    let server = server_key(6, 443, 40_000);
    let isn = 1_000;
    let server_isn = 5_000;

    let syn = tcp_event(client.clone(), SECOND, 0x02, isn, 0, 0, 0);
    state.tcp(&syn, upload.clone());
    assert_eq!(state.tcp.len(), 1);
    assert!(state.windows.is_empty());

    let synack = tcp_event(
        server.clone(),
        SECOND + 250 * MS,
        0x12,
        server_isn,
        isn + 1,
        0,
        0,
    );
    state.tcp(&synack, download.clone());
    assert!(state.windows.is_empty());

    let ack = tcp_event(
        client,
        SECOND + 500 * MS,
        0x10,
        isn + 1,
        server_isn + 1,
        0,
        0,
    );
    state.tcp(&ack, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("completed handshake row");
    assert_eq!(row.completed, 1);
    assert_eq!(row.excluded, 0);
    assert_eq!(row.synack_ns, Some(250 * MS));
    assert_eq!(row.handshake_ns, Some(500 * MS));
    assert_eq!(row.start_ns, SECOND);
    assert_eq!(row.end_ns, SECOND + 500 * MS);
    assert_eq!(state.tcp.len(), 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn tcp_syn_retries_and_syn_payload_are_excluded() {
    let mut state = State::default();
    let tuple = tcp_tuple(40_001);
    let upload = identity([3; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity([4; 16], tuple, Some(lan_prefix()), Direction::Download);
    let client = client_key(6, 40_001, 443);
    let server = server_key(6, 443, 40_001);
    let isn = 2_000;

    state.tcp(
        &tcp_event(client.clone(), SECOND, 0x02, isn, 0, 0, 0),
        upload.clone(),
    );
    state.tcp(
        &tcp_event(client.clone(), SECOND + 100 * MS, 0x02, isn, 0, 0, 0),
        upload.clone(),
    );
    let retrying = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("retry row");
    assert_eq!(retrying.retries, 1);
    assert_eq!(state.tcp.len(), 1);

    state.tcp(
        &tcp_event(
            server.clone(),
            SECOND + 300 * MS,
            0x12,
            6_000,
            isn + 1,
            0,
            0,
        ),
        download.clone(),
    );
    state.tcp(
        &tcp_event(
            client.clone(),
            SECOND + 500 * MS,
            0x10,
            isn + 1,
            6_001,
            0,
            0,
        ),
        upload.clone(),
    );
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("retried handshake row");
    assert_eq!(row.completed, 1);
    assert_eq!(row.excluded, 1);
    assert_eq!(row.retries, 1);
    assert_eq!(row.synack_ns, None);
    assert_eq!(row.handshake_ns, None);
    assert_eq!(row.start_ns, SECOND);
    assert_eq!(row.end_ns, SECOND + 500 * MS);

    let payload_tuple = tcp_tuple(40_002);
    let payload_upload = identity(
        [5; 16],
        payload_tuple,
        Some(lan_prefix()),
        Direction::Upload,
    );
    let payload_download = identity(
        [6; 16],
        payload_tuple,
        Some(lan_prefix()),
        Direction::Download,
    );
    let payload_client = client_key(6, 40_002, 443);
    let payload_server = server_key(6, 443, 40_002);
    state.tcp(
        &tcp_event(payload_client.clone(), 2 * SECOND, 0x02, 3_000, 0, 12, 0),
        payload_upload.clone(),
    );
    state.tcp(
        &tcp_event(
            payload_server,
            2 * SECOND + 100 * MS,
            0x12,
            7_000,
            3_001,
            0,
            0,
        ),
        payload_download.clone(),
    );
    state.tcp(
        &tcp_event(
            payload_client,
            2 * SECOND + 200 * MS,
            0x10,
            3_001,
            7_001,
            0,
            0,
        ),
        payload_upload.clone(),
    );
    let payload_row = state
        .windows
        .get(&payload_upload.quality_flow_id)
        .expect("SYN payload row");
    assert_eq!(payload_row.completed, 1);
    assert_eq!(payload_row.excluded, 1);
    assert_eq!(payload_row.synack_ns, None);
    assert_eq!(payload_row.handshake_ns, None);
}

#[test]
fn tcp_handshake_timeout_is_counted_once_and_late_ack_is_late() {
    let mut state = State {
        deadline: 10 * SECOND,
        ..State::default()
    };
    let tuple = tcp_tuple(40_003);
    let upload = identity([7; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let client = client_key(6, 40_003, 443);
    state.tcp(
        &tcp_event(client, SECOND, 0x02, 4_000, 0, 0, 0),
        upload.clone(),
    );

    state.expire(SECOND + 10 * SECOND);
    assert!(state.windows.is_empty());
    state.expire(SECOND + 10 * SECOND + 1);
    assert_eq!(
        state
            .windows
            .get(&upload.quality_flow_id)
            .expect("handshake row")
            .timeouts,
        1
    );
    assert_eq!(state.tcp.len(), 1);
    state.expire(SECOND + 10 * SECOND + 2);
    assert_eq!(
        state
            .windows
            .get(&upload.quality_flow_id)
            .expect("handshake row")
            .timeouts,
        1
    );
    state.expire(SECOND + 15 * SECOND + 1);
    assert!(state.tcp.is_empty());

    let mut late_state = State {
        deadline: 10 * SECOND,
        ..State::default()
    };
    let late_tuple = tcp_tuple(40_004);
    let late_upload = identity([8; 16], late_tuple, Some(lan_prefix()), Direction::Upload);
    let late_client = client_key(6, 40_004, 443);
    late_state.tcp(
        &tcp_event(late_client.clone(), SECOND, 0x02, 5_000, 0, 0, 0),
        late_upload.clone(),
    );
    late_state.tcp(
        &tcp_event(
            late_client,
            SECOND + 10 * SECOND + 1,
            0x10,
            5_001,
            9_001,
            0,
            0,
        ),
        late_upload.clone(),
    );
    let late_row = late_state
        .windows
        .get(&late_upload.quality_flow_id)
        .expect("late ACK row");
    assert_eq!(late_row.timeouts, 1);
    assert_eq!(late_row.late, 1);
    assert_eq!(late_row.completed, 0);
    assert!(late_state.tcp.is_empty());
}

#[test]
fn tcp_resets_count_handshake_established_and_unknown_phases() {
    let mut state = State::default();
    let tuple = tcp_tuple(40_005);
    let upload = identity([9; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity([10; 16], tuple, Some(lan_prefix()), Direction::Download);
    let client = client_key(6, 40_005, 443);
    let server = server_key(6, 443, 40_005);
    state.tcp(
        &tcp_event(client.clone(), SECOND, 0x02, 1_000, 0, 0, 0),
        upload.clone(),
    );
    state.tcp(
        &tcp_event(server, SECOND + 100 * MS, 0x04, 0, 0, 0, 0),
        download.clone(),
    );
    let reset = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("handshake reset row");
    assert_eq!(reset.resets[1][0], 1);
    assert!(state.tcp.is_empty());

    let complete_tuple = tcp_tuple(40_006);
    let complete_upload = identity(
        [11; 16],
        complete_tuple,
        Some(lan_prefix()),
        Direction::Upload,
    );
    let complete_download = identity(
        [12; 16],
        complete_tuple,
        Some(lan_prefix()),
        Direction::Download,
    );
    let complete_client = client_key(6, 40_006, 443);
    let complete_server = server_key(6, 443, 40_006);
    state.tcp(
        &tcp_event(complete_client.clone(), 2 * SECOND, 0x02, 2_000, 0, 0, 0),
        complete_upload.clone(),
    );
    state.tcp(
        &tcp_event(
            complete_server,
            2 * SECOND + 50 * MS,
            0x12,
            3_000,
            2_001,
            0,
            0,
        ),
        complete_download.clone(),
    );
    state.tcp(
        &tcp_event(
            complete_client.clone(),
            2 * SECOND + 100 * MS,
            0x10,
            2_001,
            3_001,
            0,
            0,
        ),
        complete_upload.clone(),
    );
    state.tcp(
        &tcp_event(complete_client, 2 * SECOND + 200 * MS, 0x04, 0, 0, 0, 0),
        complete_upload.clone(),
    );
    let complete_row = state
        .windows
        .get(&complete_upload.quality_flow_id)
        .expect("established reset row");
    assert_eq!(complete_row.resets[0][1], 1);
    assert!(state.tcp.is_empty());

    let unknown_tuple = tcp_tuple(40_007);
    let unknown_upload = identity(
        [13; 16],
        unknown_tuple,
        Some(lan_prefix()),
        Direction::Upload,
    );
    let unknown_client = client_key(6, 40_007, 443);
    state.tcp(
        &tcp_event(unknown_client, 3 * SECOND, 0x04, 0, 0, 0, 0),
        unknown_upload.clone(),
    );
    let unknown_row = state
        .windows
        .get(&unknown_upload.quality_flow_id)
        .expect("unknown reset row");
    assert_eq!(unknown_row.resets[0][2], 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn tcp_deep_detail_records_zero_window_and_congestion_signals() {
    let mut state = State {
        mode: (true, true, false),
        ..State::default()
    };
    let tuple = tcp_tuple(40_008);
    let upload = identity([14; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity([15; 16], tuple, Some(lan_prefix()), Direction::Download);
    let client = client_key(6, 40_008, 443);
    let server = server_key(6, 443, 40_008);
    let isn = 1_000;
    let server_isn = 5_000;
    state.tcp(
        &tcp_event(client.clone(), SECOND, 0x02, isn, 0, 0, 3),
        upload.clone(),
    );
    state.tcp(
        &tcp_event(server, SECOND + 100 * MS, 0x12, server_isn, isn + 1, 0, 3),
        download.clone(),
    );
    state.tcp(
        &tcp_event(
            client.clone(),
            SECOND + 200 * MS,
            0x10,
            isn + 1,
            server_isn + 1,
            0,
            2,
        ),
        upload.clone(),
    );
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("deep handshake row");
    assert_eq!(row.completed, 1);
    assert_eq!(row.zero_window, 0);

    state.tcp(
        &tcp_event(
            client.clone(),
            SECOND + 300 * MS,
            0x10,
            isn + 1,
            server_isn + 1,
            0,
            3,
        ),
        upload.clone(),
    );
    assert_eq!(
        state
            .windows
            .get(&upload.quality_flow_id)
            .expect("zero window row")
            .zero_window,
        1
    );

    state.tcp(
        &tcp_event(
            client.clone(),
            SECOND + 400 * MS,
            0xd0,
            isn + 1,
            server_isn + 1,
            0,
            14,
        ),
        upload.clone(),
    );
    let congested = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("congestion row");
    assert_eq!(congested.ce, 1);
    assert_eq!(congested.ece, 1);
    assert_eq!(congested.cwr, 1);

    state.tcp(
        &tcp_event(
            client,
            SECOND + 500 * MS,
            0x10,
            isn + 1,
            server_isn + 1,
            0,
            1,
        ),
        upload.clone(),
    );
    assert_eq!(
        state
            .windows
            .get(&upload.quality_flow_id)
            .expect("shallow detail row")
            .zero_window,
        1
    );

    let mut shallow_state = State {
        mode: (true, false, false),
        ..State::default()
    };
    let shallow_tuple = tcp_tuple(40_009);
    let shallow_upload = identity(
        [16; 16],
        shallow_tuple,
        Some(lan_prefix()),
        Direction::Upload,
    );
    let shallow_download = identity(
        [17; 16],
        shallow_tuple,
        Some(lan_prefix()),
        Direction::Download,
    );
    let shallow_client = client_key(6, 40_009, 443);
    let shallow_server = server_key(6, 443, 40_009);
    shallow_state.tcp(
        &tcp_event(shallow_client.clone(), SECOND, 0x02, 1_000, 0, 0, 3),
        shallow_upload.clone(),
    );
    shallow_state.tcp(
        &tcp_event(shallow_server, SECOND + 100 * MS, 0x12, 5_000, 1_001, 0, 3),
        shallow_download.clone(),
    );
    shallow_state.tcp(
        &tcp_event(
            shallow_client.clone(),
            SECOND + 200 * MS,
            0x10,
            1_001,
            5_001,
            0,
            2,
        ),
        shallow_upload.clone(),
    );
    shallow_state.tcp(
        &tcp_event(shallow_client, SECOND + 300 * MS, 0x10, 1_001, 5_001, 0, 3),
        shallow_upload.clone(),
    );
    assert_eq!(
        shallow_state
            .windows
            .get(&shallow_upload.quality_flow_id)
            .expect("shallow handshake row")
            .zero_window,
        0
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn tcp_deep_retransmission_counts_suspected_bytes_per_direction() {
    let mut state = State {
        mode: (true, true, true),
        ..State::default()
    };
    let tuple = tcp_tuple(40_010);
    let upload = identity([18; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity([19; 16], tuple, Some(lan_prefix()), Direction::Download);
    let client = client_key(6, 40_010, 443);
    let server = server_key(6, 443, 40_010);
    let isn = 1_000;
    let server_isn = 5_000;
    state.tcp(
        &tcp_event(client.clone(), SECOND, 0x02, isn, 0, 0, 2),
        upload.clone(),
    );
    state.tcp(
        &tcp_event(
            server.clone(),
            SECOND + 10 * MS,
            0x12,
            server_isn,
            isn + 1,
            0,
            2,
        ),
        download.clone(),
    );
    state.tcp(
        &tcp_event(
            client.clone(),
            SECOND + 20 * MS,
            0x10,
            isn + 1,
            server_isn + 1,
            0,
            2,
        ),
        upload.clone(),
    );
    let completed = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("deep handshake row");
    assert_eq!(completed.completed, 1);
    assert_eq!(completed.synack_ns, Some(10 * MS));
    assert_eq!(completed.handshake_ns, Some(20 * MS));

    let data = tcp_event(
        client.clone(),
        2 * SECOND,
        0x10,
        isn + 1,
        server_isn + 1,
        100,
        18,
    );
    state.tcp(&data, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("payload row");
    assert_eq!(row.payload_bytes, [100, 0]);
    assert_eq!(row.suspected_bytes, [0, 0]);
    assert_eq!(row.excluded, 0);

    let early = tcp_event(
        client.clone(),
        2 * SECOND + 999_999,
        0x10,
        isn + 1,
        server_isn + 1,
        100,
        18,
    );
    state.tcp(&early, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("early retry row");
    assert_eq!(row.payload_bytes, [100, 0]);
    assert_eq!(row.suspected_bytes, [0, 0]);
    assert_eq!(row.excluded, 1);

    let retransmit = tcp_event(
        client.clone(),
        2 * SECOND + MS,
        0x10,
        isn + 1,
        server_isn + 1,
        100,
        18,
    );
    state.tcp(&retransmit, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("retransmit row");
    assert_eq!(row.payload_bytes, [200, 0]);
    assert_eq!(row.suspected_bytes, [100, 0]);

    let retransmit_again = tcp_event(
        client.clone(),
        2 * SECOND + 2 * MS,
        0x10,
        isn + 1,
        server_isn + 1,
        100,
        18,
    );
    state.tcp(&retransmit_again, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("second retransmit row");
    assert_eq!(row.payload_bytes, [300, 0]);
    assert_eq!(row.suspected_bytes, [200, 0]);

    let non_linear = tcp_event(
        client,
        2 * SECOND + 3 * MS,
        0x10,
        isn + 101,
        server_isn + 1,
        50,
        2,
    );
    state.tcp(&non_linear, upload.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("non-linear row");
    assert_eq!(row.payload_bytes, [300, 0]);
    assert_eq!(row.suspected_bytes, [200, 0]);
    assert_eq!(row.excluded, 2);

    let down_data = tcp_event(
        server.clone(),
        2 * SECOND + 4 * MS,
        0x10,
        server_isn + 1,
        isn + 1,
        60,
        18,
    );
    state.tcp(&down_data, download.clone());
    let down_retransmit = tcp_event(
        server,
        2 * SECOND + 5 * MS,
        0x10,
        server_isn + 1,
        isn + 1,
        60,
        18,
    );
    state.tcp(&down_retransmit, download.clone());
    let row = state
        .windows
        .get(&upload.quality_flow_id)
        .expect("download retransmit row");
    assert_eq!(row.payload_bytes, [300, 120]);
    assert_eq!(row.suspected_bytes, [200, 60]);
    assert_eq!(row.excluded, 2);
}

#[test]
fn ranges_handle_wraparound_out_of_order_and_retire_ambiguous_evidence() {
    let origin = 0xffff_fff0;
    let mut ranges = Ranges::default();
    assert_eq!(ranges.observe(1_000, origin, 16, 1, 1), Some(0));
    assert_eq!(ranges.observe(2_000, 0x0000_0010, 16, 1, 1), Some(0));
    assert_eq!(ranges.observe(3_000, 0x0000_0000, 16, 1, 1), Some(0));
    assert_eq!(ranges.observe(4_000, 0xffff_ffe0, 16, 1, 1), Some(0));
    // The youngest overlapping bytes arrived at 3,000 ns. The segment at
    // 4,000 ns is disjoint and must not extend the ambiguity interval.
    assert_eq!(ranges.observe(3_000 + 999_999, 0xffff_fff8, 16, 1, 1), None);
    assert_eq!(
        ranges.observe(3_000 + 1_000_000, 0xffff_fff8, 16, 1, 1),
        Some(16)
    );
    assert_eq!(Ranges::default().observe(1, origin, 0, 1, 1), None);

    let mut interface_change = Ranges::default();
    assert_eq!(interface_change.observe(1_000, origin, 16, 1, 1), Some(0));
    assert_eq!(
        interface_change.observe(2_000, origin.wrapping_add(16), 16, 2, 1),
        None
    );
    assert_eq!(
        interface_change.observe(3_000, origin.wrapping_add(32), 16, 2, 1),
        None
    );

    let mut time_change = Ranges::default();
    assert_eq!(time_change.observe(5_000, origin, 16, 1, 1), Some(0));
    assert_eq!(
        time_change.observe(5_000, origin.wrapping_add(16), 16, 1, 1),
        None
    );
    assert_eq!(
        time_change.observe(6_000, origin.wrapping_add(32), 16, 1, 1),
        None
    );
}

#[test]
fn dns_forwarded_nat_query_and_reply_match_across_observation_hooks() {
    let topology = topology();
    let conntrack = ConntrackContext::parse(
        "ipv4 2 udp 17 29 ESTABLISHED src=192.168.2.100 dst=198.51.100.53 sport=53000 dport=53 \
         src=198.51.100.53 dst=192.168.2.8 sport=53 dport=40000",
    );
    let query = dns_event(
        ipv4_key(ROUTER, 40_000, SERVER, 53, 17, 2),
        10 * SECOND,
        0,
        0x1234,
        0x1111,
    );
    let reply = dns_event(
        ipv4_key(SERVER, 53, ROUTER, 40_000, 17, 1),
        12 * SECOND,
        0x82,
        0x1234,
        0x1111,
    );
    let query_id = Identity::resolve(&query, &topology, &conntrack).expect("forwarded query");
    let reply_id = Identity::resolve(&reply, &topology, &conntrack).expect("forwarded reply");
    assert_eq!(query_id.original, reply_id.original);
    assert_eq!(query_id.segment, reply_id.segment);
    assert_eq!(query_id.segment, Some(lan_prefix()));
    assert_eq!(query_id.direction, Direction::Upload);
    assert_eq!(reply_id.direction, Direction::Download);
    assert!(!query_id.client_to_router);
    assert!(!reply_id.client_to_router);
    assert!(query_id.nat.expect("nat entry").source_nat);

    let mut state = State::default();
    state.dns(&query, query_id.clone());
    assert_eq!(state.dns.len(), 1);

    let wrong_question = dns_event(
        ipv4_key(SERVER, 53, ROUTER, 40_000, 17, 1),
        11 * SECOND,
        0x80,
        0x1234,
        0x2222,
    );
    let wrong_id =
        Identity::resolve(&wrong_question, &topology, &conntrack).expect("mismatched reply");
    state.dns(&wrong_question, wrong_id.clone());
    assert_eq!(state.dns.len(), 1);
    assert!(state.windows.is_empty());
    assert_eq!(state.totals.excluded, 1);

    state.dns(&reply, reply_id.clone());
    assert!(state.dns.is_empty());
    let row = state
        .windows
        .get(&query_id.quality_flow_id)
        .expect("dns row");
    assert_eq!(row.dns_ns, Some(2 * SECOND));
    assert_eq!(row.rcode, Some(2));
    assert_eq!(row.start_ns, 10 * SECOND);
    assert_eq!(row.end_ns, 12 * SECOND);
}

#[test]
fn dns_router_local_query_and_reply_resolve_to_the_same_transaction() {
    let topology = topology();
    let conntrack = ConntrackContext::default();
    let query = dns_event(
        ipv4_key(CLIENT, 53_000, ROUTER, 53, 17, 1),
        20 * SECOND,
        0,
        0x2222,
        0x3333,
    );
    let reply = dns_event(
        ipv4_key(ROUTER, 53, CLIENT, 53_000, 17, 1),
        21 * SECOND,
        0x80 | 5,
        0x2222,
        0x3333,
    );
    let query_id = Identity::resolve(&query, &topology, &conntrack).expect("router-local query");
    let reply_id = Identity::resolve(&reply, &topology, &conntrack).expect("router-local reply");
    assert!(query_id.client_to_router);
    assert!(reply_id.client_to_router);
    assert_eq!(query_id.original, reply_id.original);
    assert_eq!(query_id.original.source, CLIENT.parse::<IpAddr>().unwrap());
    assert_eq!(
        query_id.original.destination,
        ROUTER.parse::<IpAddr>().unwrap()
    );
    assert_eq!(query_id.original.destination_port, 53);
    assert_eq!(query_id.segment, Some(lan_prefix()));
    assert_eq!(query_id.direction, Direction::Upload);
    assert_eq!(reply_id.direction, Direction::Download);

    let mut state = State::default();
    state.dns(&query, query_id.clone());
    state.dns(&reply, reply_id.clone());
    let row = state
        .windows
        .get(&query_id.quality_flow_id)
        .expect("router-local dns row");
    assert_eq!(row.dns_ns, Some(SECOND));
    assert_eq!(row.rcode, Some(5));
}

#[test]
#[allow(clippy::too_many_lines)]
fn dns_duplicate_queries_responses_and_expiry_are_excluded() {
    let tuple = dns_tuple(53_000);
    let id = identity([40; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let key = client_key(17, 53_000, 53);
    let mut state = State::default();

    state.dns(
        &dns_event(key.clone(), SECOND, 0, 0x1111, 0xaaaa),
        id.clone(),
    );
    state.dns(
        &dns_event(key.clone(), SECOND + 100 * MS, 0, 0x1111, 0xaaaa),
        id.clone(),
    );
    assert_eq!(state.dns.len(), 1);
    state.dns(
        &dns_event(key.clone(), 2 * SECOND, 0x80, 0x1111, 0xaaaa),
        id.clone(),
    );
    assert!(state.dns.is_empty());
    assert!(state.windows.is_empty());
    assert_eq!(state.totals.excluded, 1);

    state.dns(
        &dns_event(key.clone(), 3 * SECOND, 0, 0x2222, 0xbbbb),
        id.clone(),
    );
    state.dns(
        &dns_event(key.clone(), 3 * SECOND + 500 * MS, 0x83, 0x2222, 0xbbbb),
        id.clone(),
    );
    let row = state
        .windows
        .get(&id.quality_flow_id)
        .expect("dns success row");
    assert_eq!(row.dns_ns, Some(500 * MS));
    assert_eq!(row.rcode, Some(3));
    state.dns(
        &dns_event(key.clone(), 4 * SECOND, 0x83, 0x2222, 0xbbbb),
        id.clone(),
    );
    assert_eq!(state.totals.excluded, 2);
    assert_eq!(
        state
            .windows
            .get(&id.quality_flow_id)
            .expect("unchanged dns success row")
            .dns_ns,
        Some(500 * MS)
    );

    let mut expiry = State::default();
    expiry.dns(
        &dns_event(key.clone(), 10 * SECOND, 0, 0x3333, 0xcccc),
        id.clone(),
    );
    expiry.expire(10 * SECOND + 5 * SECOND);
    assert_eq!(expiry.dns.len(), 1);
    assert!(expiry.windows.is_empty());
    expiry.expire(10 * SECOND + 5 * SECOND + 1);
    assert!(expiry.dns.is_empty());
    let timed_out = expiry
        .windows
        .get(&id.quality_flow_id)
        .expect("dns timeout row");
    assert_eq!(timed_out.dns_timeouts, 1);
    assert_eq!(timed_out.dns_ns, None);
    assert_eq!(timed_out.end_ns, 10 * SECOND + 5 * SECOND + 1);
    expiry.dns(
        &dns_event(key.clone(), 16 * SECOND, 0x80, 0x3333, 0xcccc),
        id.clone(),
    );
    assert_eq!(expiry.totals.excluded, 1);
    assert_eq!(
        expiry
            .windows
            .get(&id.quality_flow_id)
            .expect("dns timeout row")
            .dns_timeouts,
        1
    );

    let mut boundary = State::default();
    let boundary_id = identity([41; 16], tuple, Some(lan_prefix()), Direction::Upload);
    boundary.dns(
        &dns_event(key.clone(), 20 * SECOND, 0, 0x4444, 0xdddd),
        boundary_id.clone(),
    );
    boundary.dns(
        &dns_event(key.clone(), 25 * SECOND, 0x85, 0x4444, 0xdddd),
        boundary_id.clone(),
    );
    let boundary_row = boundary
        .windows
        .get(&boundary_id.quality_flow_id)
        .expect("five second dns row");
    assert_eq!(boundary_row.dns_ns, Some(5 * SECOND));
    assert_eq!(boundary_row.rcode, Some(5));

    let mut late = State::default();
    let late_id = identity([42; 16], tuple, Some(lan_prefix()), Direction::Upload);
    late.dns(
        &dns_event(key.clone(), 30 * SECOND, 0, 0x5555, 0xeeee),
        late_id.clone(),
    );
    late.dns(
        &dns_event(key, 35 * SECOND + 1, 0x80, 0x5555, 0xeeee),
        late_id.clone(),
    );
    assert!(late.dns.is_empty());
    assert!(late.windows.is_empty());
    assert_eq!(late.totals.excluded, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn permission_mode_switches_rotate_generation_and_clear_queued_state() {
    let _guard = lock_test_state();

    set_mode(false, false, false);
    let base_generation = {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (false, false, false));
        state.generation
    };
    set_mode(false, true, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (false, false, false));
        assert_eq!(state.generation, base_generation);
    }

    set_handshake_timeout(1);
    assert_eq!(
        STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline,
        3 * SECOND
    );
    set_handshake_timeout(60);
    assert_eq!(
        STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline,
        30 * SECOND
    );
    set_handshake_timeout(20);
    assert_eq!(
        STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline,
        20 * SECOND
    );

    set_mode(true, false, true);
    let basic_generation = {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, false, false));
        assert_eq!(state.generation, base_generation.wrapping_add(1).max(1));
        assert_eq!(state.deadline, 20 * SECOND);
        state.generation
    };
    set_mode(true, false, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.generation, basic_generation);
        assert!(state.windows.is_empty());
    }

    let tuple = tcp_tuple(41_000);
    let id = identity([50; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let queued = tcp_event(client_key(6, 41_000, 443), 5 * SECOND, 0x10, 1, 1, 0, 0);
    {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.record(&id, 5 * SECOND, |row| row.completed = 1);
        state.pending.push(queued);
        state.coverage_gap = true;
    }
    set_mode(true, false, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.generation, basic_generation);
        assert_eq!(state.windows.len(), 1);
        assert_eq!(state.pending.len(), 1);
        assert!(state.coverage_gap);
    }

    set_mode(true, true, false);
    let deep_generation = {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, true, false));
        assert_eq!(state.generation, basic_generation.wrapping_add(1).max(1));
        assert_eq!(state.deadline, 20 * SECOND);
        assert!(state.windows.is_empty());
        assert!(state.tcp.is_empty());
        assert!(state.dns.is_empty());
        assert!(state.pending.is_empty());
        assert!(!state.coverage_gap);
        state.generation
    };

    set_mode(true, true, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, true, true));
        assert_eq!(state.generation, deep_generation.wrapping_add(1).max(1));
    }
    {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.generation = u32::MAX;
    }
    set_mode(true, true, false);
    let recovered_generation = {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, true, false));
        assert_eq!(state.generation, 1);
        state.generation
    };
    set_mode(false, true, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (false, false, false));
        assert_eq!(
            state.generation,
            recovered_generation.wrapping_add(1).max(1)
        );
        assert!(state.windows.is_empty());
    }
    assert!(super::drain().is_empty());
}

#[test]
fn apply_mode_settings_changed_resets_state_and_generation() {
    let _guard = lock_test_state();
    set_mode(true, false, false);
    let (baseline_generation, baseline_deadline) = {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, false, false));
        (state.generation, state.deadline)
    };
    let upload = identity(
        [60; 16],
        tcp_tuple(41_100),
        Some(lan_prefix()),
        Direction::Upload,
    );
    let dns_id = identity(
        [61; 16],
        dns_tuple(53_100),
        Some(lan_prefix()),
        Direction::Upload,
    );
    let syn = tcp_event(client_key(6, 41_100, 443), 5 * SECOND, 0x02, 1, 0, 0, 0);
    let query = dns_event(client_key(17, 53_100, 53), 5 * SECOND, 0, 0x1111, 0xaaaa);
    {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.tcp(&syn, upload.clone());
        state.dns(&query, dns_id);
        state.record(&upload, 5 * SECOND, |row| row.completed = 1);
        state.pending.push(syn);
        state.coverage_gap = true;
        state.totals.dropped = 3;
        assert!(!state.tcp.is_empty());
        assert!(!state.dns.is_empty());
        assert!(!state.windows.is_empty());
        assert_eq!(state.pending.len(), 1);
    }

    apply_mode(true, false, false, false);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, false, false));
        assert_eq!(state.generation, baseline_generation);
        assert_eq!(state.deadline, baseline_deadline);
        assert_eq!(state.tcp.len(), 1);
        assert_eq!(state.dns.len(), 1);
        assert_eq!(state.windows.len(), 1);
        assert_eq!(state.pending.len(), 1);
        assert!(state.coverage_gap);
        assert_eq!(state.totals.dropped, 3);
    }

    apply_mode(true, false, false, true);
    {
        let mut state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (true, false, false));
        assert_eq!(state.generation, baseline_generation.wrapping_add(1).max(1));
        assert_eq!(state.deadline, baseline_deadline);
        assert!(state.tcp.is_empty());
        assert!(state.dns.is_empty());
        assert!(state.windows.is_empty());
        assert!(state.pending.is_empty());
        assert!(!state.coverage_gap);
        assert_eq!(state.totals.dropped, 0);
        state.generation = u32::MAX;
    }

    apply_mode(false, true, true, true);
    {
        let state = STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.mode, (false, false, false));
        assert_eq!(state.generation, 1);
    }
    assert!(super::drain().is_empty());
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0);
        self.next() % n
    }
}

fn synthetic_connection(
    index: usize,
    tag: u8,
    port_base: u16,
) -> (FlowTuple, FlowKey, FlowKey, Identity, Identity) {
    let port = port_base + u16::try_from(index).expect("connection index fits port");
    let tuple = tcp_tuple(port);
    let client = client_key(6, port, 443);
    let server = server_key(6, 443, port);
    let mut upload_id = [0u8; 16];
    upload_id[0] = tag;
    upload_id[1] = 1;
    upload_id[8..].copy_from_slice(&(index as u64).to_be_bytes());
    let mut download_id = upload_id;
    download_id[1] = 2;
    let upload = identity(upload_id, tuple, Some(lan_prefix()), Direction::Upload);
    let download = identity(download_id, tuple, Some(lan_prefix()), Direction::Download);
    (tuple, client, server, upload, download)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct HandshakeExpect {
    completed: u64,
    retries: u64,
    excluded: u64,
    synack_ns: Option<u64>,
    handshake_ns: Option<u64>,
    timeouts: u64,
    late: u64,
    start_ns: u64,
    end_ns: u64,
}

#[derive(Debug, Default)]
struct HandshakeCoverage {
    normal: usize,
    wrap: usize,
    syn_retry: usize,
    duplicate_synack: usize,
    duplicate_ack: usize,
    timeout: usize,
    late_ack: usize,
    out_of_order: usize,
}

#[test]
#[allow(clippy::too_many_lines)]
fn synthetic_1200_connection_handshake_accuracy_is_exact() {
    const CONNECTIONS: usize = 1200;
    const BATCH: usize = 400;
    let mut rng = SplitMix64::new(0x5eed_0001_51a7_0001);
    let mut coverage = HandshakeCoverage::default();
    let mut mismatches = 0usize;
    let mut samples = Vec::new();

    for batch_start in (0..CONNECTIONS).step_by(BATCH) {
        let batch_end = (batch_start + BATCH).min(CONNECTIONS);
        let mut state = State {
            mode: (true, true, false),
            deadline: 10 * SECOND,
            ..State::default()
        };
        for index in batch_start..batch_end {
            let (_tuple, client, server, upload, download) = synthetic_connection(index, 1, 30_000);
            let start = SECOND + u64::try_from(index).expect("index") * 10 * SECOND;
            let synack_delay = (5 + rng.below(45)) * MS;
            let ack_delay = (2 + rng.below(18)) * MS;
            let wrap = index % 5 == 0;
            let client_isn = if wrap {
                0xffff_fffc + u32::try_from(rng.below(3)).expect("wrap offset")
            } else {
                rng.next() as u32
            };
            let server_isn = if wrap {
                0xffff_fffc + u32::try_from(rng.below(3)).expect("wrap offset")
            } else {
                rng.next() as u32
            };
            if wrap {
                coverage.wrap += 1;
            }

            let scenario = index % 12;
            let expected = match scenario {
                0..=5 => {
                    coverage.normal += 1;
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    let synack_time = start + synack_delay;
                    state.tcp(
                        &tcp_event(
                            server,
                            synack_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    let ack_time = synack_time + ack_delay;
                    state.tcp(
                        &tcp_event(
                            client,
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        completed: 1,
                        synack_ns: Some(synack_delay),
                        handshake_ns: Some(synack_delay + ack_delay),
                        start_ns: start,
                        end_ns: ack_time,
                        ..HandshakeExpect::default()
                    }
                }
                6 => {
                    coverage.syn_retry += 1;
                    let retries = 1 + rng.below(3);
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    for retry in 1..=retries {
                        state.tcp(
                            &tcp_event(
                                client.clone(),
                                start + retry * MS,
                                0x02,
                                client_isn,
                                0,
                                0,
                                2,
                            ),
                            upload.clone(),
                        );
                    }
                    let synack_time = start + synack_delay;
                    state.tcp(
                        &tcp_event(
                            server,
                            synack_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    let ack_time = synack_time + ack_delay;
                    state.tcp(
                        &tcp_event(
                            client,
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        completed: 1,
                        retries,
                        excluded: 1,
                        start_ns: start,
                        end_ns: ack_time,
                        ..HandshakeExpect::default()
                    }
                }
                7 => {
                    coverage.duplicate_synack += 1;
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    let synack_time = start + synack_delay;
                    let duplicate_time = if index % 2 == 0 {
                        synack_time
                    } else {
                        synack_time + MS
                    };
                    state.tcp(
                        &tcp_event(
                            server.clone(),
                            synack_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    state.tcp(
                        &tcp_event(
                            server,
                            duplicate_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    let ack_time = synack_time + ack_delay;
                    state.tcp(
                        &tcp_event(
                            client,
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        completed: 1,
                        excluded: 1,
                        start_ns: start,
                        end_ns: ack_time,
                        ..HandshakeExpect::default()
                    }
                }
                8 => {
                    coverage.duplicate_ack += 1;
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    let synack_time = start + synack_delay;
                    state.tcp(
                        &tcp_event(
                            server,
                            synack_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    let ack_time = synack_time + ack_delay;
                    state.tcp(
                        &tcp_event(
                            client.clone(),
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    let duplicate_time = if index % 2 == 0 {
                        ack_time
                    } else {
                        ack_time + MS
                    };
                    state.tcp(
                        &tcp_event(
                            client,
                            duplicate_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        completed: 1,
                        synack_ns: Some(synack_delay),
                        handshake_ns: Some(synack_delay + ack_delay),
                        start_ns: start,
                        end_ns: duplicate_time,
                        ..HandshakeExpect::default()
                    }
                }
                9 => {
                    coverage.timeout += 1;
                    state.tcp(
                        &tcp_event(client, start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    let expire_at = start + 10 * SECOND + 1;
                    state.expire(expire_at);
                    HandshakeExpect {
                        timeouts: 1,
                        start_ns: start,
                        end_ns: expire_at,
                        ..HandshakeExpect::default()
                    }
                }
                10 => {
                    coverage.late_ack += 1;
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    let late_time = start + 10 * SECOND + 1;
                    state.tcp(
                        &tcp_event(
                            client,
                            late_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        timeouts: 1,
                        late: 1,
                        start_ns: start,
                        end_ns: late_time,
                        ..HandshakeExpect::default()
                    }
                }
                _ => {
                    coverage.out_of_order += 1;
                    state.tcp(
                        &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                    state.tcp(
                        &tcp_event(
                            client.clone(),
                            start + MS,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    let synack_time = start + synack_delay;
                    state.tcp(
                        &tcp_event(
                            server,
                            synack_time,
                            0x12,
                            server_isn,
                            client_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        download.clone(),
                    );
                    let ack_time = synack_time + ack_delay;
                    state.tcp(
                        &tcp_event(
                            client,
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                    HandshakeExpect {
                        completed: 1,
                        excluded: 1,
                        start_ns: start,
                        end_ns: ack_time,
                        ..HandshakeExpect::default()
                    }
                }
            };

            let Some(row) = state.windows.get(&upload.quality_flow_id) else {
                mismatches += 1;
                if samples.len() < 10 {
                    samples.push(format!(
                        "connection {index} scenario {scenario}: missing window, expected {expected:?}"
                    ));
                }
                continue;
            };
            let actual = HandshakeExpect {
                completed: row.completed,
                retries: row.retries,
                excluded: row.excluded,
                synack_ns: row.synack_ns,
                handshake_ns: row.handshake_ns,
                timeouts: row.timeouts,
                late: row.late,
                start_ns: row.start_ns,
                end_ns: row.end_ns,
            };
            if actual != expected {
                mismatches += 1;
                if samples.len() < 10 {
                    samples.push(format!(
                        "connection {index} scenario {scenario}: expected {expected:?}, got {actual:?}"
                    ));
                }
            }
        }
    }

    let matched = CONNECTIONS.saturating_sub(mismatches);
    let accuracy = matched as f64 * 100.0 / CONNECTIONS as f64;
    println!(
        "synthetic handshake: matched {matched}/{CONNECTIONS} ({accuracy:.2}%), tolerance=exact (0 mismatches, 0 ns), coverage={coverage:?}"
    );
    assert_eq!(
        mismatches,
        0,
        "handshake accuracy {accuracy:.2}% below tolerance 100%; samples:\n{}",
        samples.join("\n")
    );
}

fn shuffle_chunk(rng: &mut SplitMix64, values: &mut [usize]) {
    for i in (1..values.len()).rev() {
        let j = usize::try_from(rng.below(u64::try_from(i + 1).expect("bound"))).expect("index");
        values.swap(i, j);
    }
}

fn payload_order(rng: &mut SplitMix64, unique: usize, out_of_order: bool) -> Vec<usize> {
    let mut order: Vec<usize> = (0..unique).collect();
    if out_of_order {
        for chunk in order.chunks_mut(4) {
            shuffle_chunk(rng, chunk);
        }
    }
    order
}

fn payload_duplicates(rng: &mut SplitMix64, unique: usize, count: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    let start = usize::try_from(rng.below(u64::try_from(unique).expect("unique"))).expect("start");
    let stride = 1 + usize::try_from(rng.below(7)).expect("stride");
    (0..count)
        .map(|offset| (start + offset * stride) % unique)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn feed_payload_stream(
    state: &mut State,
    key: &FlowKey,
    id: &Identity,
    seq_base: u32,
    segment_len: u32,
    order: &[usize],
    duplicates: &[usize],
    time: &mut u64,
    ack: u32,
) {
    let feed = |state: &mut State, time: &mut u64, segment: usize| {
        let offset = u32::try_from(segment)
            .expect("segment index")
            .wrapping_mul(segment_len);
        state.tcp(
            &tcp_event(
                key.clone(),
                *time,
                0x10,
                seq_base.wrapping_add(offset),
                ack,
                segment_len,
                18,
            ),
            id.clone(),
        );
        *time += 2 * MS;
    };
    for &segment in order {
        feed(state, time, segment);
    }
    for &segment in duplicates {
        feed(state, time, segment);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn synthetic_1200_connection_payload_overlap_levels_are_within_tolerance() {
    const CONNECTIONS: usize = 1200;
    const BATCH: usize = 400;
    const OBSERVED_SEGMENTS: usize = 100;
    const TOLERANCE_PP: f64 = 0.05;

    for (retransmits, label) in [(0usize, "0%"), (1usize, "1%"), (5usize, "5%")] {
        let mut rng = SplitMix64::new(0xa11c_e000_0000_0001 ^ ((retransmits as u64) << 32));
        let mut mismatches = 0usize;
        let mut samples = Vec::new();
        let mut actual_payload = 0u64;
        let mut actual_suspected = 0u64;
        let mut expected_suspected = 0u64;
        let mut wrap_count = 0usize;
        let mut out_of_order_count = 0usize;
        let mut handshake_retry_count = 0usize;
        let mut duplicate_ack_count = 0usize;

        for batch_start in (0..CONNECTIONS).step_by(BATCH) {
            let batch_end = (batch_start + BATCH).min(CONNECTIONS);
            let mut state = State {
                mode: (true, true, true),
                deadline: 10 * SECOND,
                ..State::default()
            };
            for index in batch_start..batch_end {
                let (_tuple, client, server, upload, download) =
                    synthetic_connection(index, 2, 40_000);
                let start = SECOND + u64::try_from(index).expect("index") * 2 * SECOND;
                let segment_len = [64u32, 128, 256, 536, 1000, 1200, 1400, 1460]
                    [usize::try_from(rng.below(8)).expect("segment size")];
                let wrap = index % 5 == 0;
                let client_isn = if wrap {
                    wrap_count += 1;
                    0xffff_ff00u32.wrapping_add(u32::try_from(rng.below(200)).expect("wrap offset"))
                } else {
                    rng.next() as u32
                };
                let server_isn = if wrap {
                    0xffff_ff00u32.wrapping_add(u32::try_from(rng.below(200)).expect("wrap offset"))
                } else {
                    rng.next() as u32
                };
                let synack_delay = (10 + rng.below(40)) * MS;
                let ack_delay = (5 + rng.below(20)) * MS;
                let handshake_retry = index % 9 == 0;
                let duplicate_ack = index % 11 == 0;
                if handshake_retry {
                    handshake_retry_count += 1;
                }
                if duplicate_ack {
                    duplicate_ack_count += 1;
                }

                state.tcp(
                    &tcp_event(client.clone(), start, 0x02, client_isn, 0, 0, 2),
                    upload.clone(),
                );
                if handshake_retry {
                    state.tcp(
                        &tcp_event(client.clone(), start + MS, 0x02, client_isn, 0, 0, 2),
                        upload.clone(),
                    );
                }
                let synack_time = start + synack_delay;
                state.tcp(
                    &tcp_event(
                        server.clone(),
                        synack_time,
                        0x12,
                        server_isn,
                        client_isn.wrapping_add(1),
                        0,
                        2,
                    ),
                    download.clone(),
                );
                let ack_time = synack_time + ack_delay;
                state.tcp(
                    &tcp_event(
                        client.clone(),
                        ack_time,
                        0x10,
                        client_isn.wrapping_add(1),
                        server_isn.wrapping_add(1),
                        0,
                        2,
                    ),
                    upload.clone(),
                );
                if duplicate_ack {
                    state.tcp(
                        &tcp_event(
                            client.clone(),
                            ack_time,
                            0x10,
                            client_isn.wrapping_add(1),
                            server_isn.wrapping_add(1),
                            0,
                            2,
                        ),
                        upload.clone(),
                    );
                }

                let unique = OBSERVED_SEGMENTS - retransmits;
                let out_of_order = index % 5 != 1;
                if out_of_order {
                    out_of_order_count += 1;
                }
                let upload_order = payload_order(&mut rng, unique, out_of_order);
                let download_order = payload_order(&mut rng, unique, out_of_order);
                let upload_duplicates = payload_duplicates(&mut rng, unique, retransmits);
                let download_duplicates = payload_duplicates(&mut rng, unique, retransmits);
                let mut time = ack_time + 2 * MS;
                feed_payload_stream(
                    &mut state,
                    &client,
                    &upload,
                    client_isn.wrapping_add(1),
                    segment_len,
                    &upload_order,
                    &upload_duplicates,
                    &mut time,
                    server_isn.wrapping_add(1),
                );
                feed_payload_stream(
                    &mut state,
                    &server,
                    &download,
                    server_isn.wrapping_add(1),
                    segment_len,
                    &download_order,
                    &download_duplicates,
                    &mut time,
                    client_isn.wrapping_add(1),
                );

                let expected_payload =
                    u64::from(segment_len) * u64::try_from(OBSERVED_SEGMENTS).expect("segments");
                let expected_overlap =
                    u64::from(segment_len) * u64::try_from(retransmits).expect("retransmits");
                expected_suspected += expected_overlap;
                let expected_excluded = u64::from(handshake_retry);
                let Some(row) = state.windows.get(&upload.quality_flow_id) else {
                    mismatches += 1;
                    if samples.len() < 10 {
                        samples.push(format!(
                            "{label} connection {index}: missing window, expected payload={expected_payload} suspected={expected_overlap}"
                        ));
                    }
                    continue;
                };
                actual_payload += row.payload_bytes[0];
                actual_suspected += row.suspected_bytes[0];
                let matched = row.completed == 1
                    && row.retries == u64::from(handshake_retry)
                    && row.excluded == expected_excluded
                    && row.payload_bytes == [expected_payload, expected_payload]
                    && row.suspected_bytes == [expected_overlap, expected_overlap];
                if !matched {
                    mismatches += 1;
                    if samples.len() < 10 {
                        samples.push(format!(
                            "{label} connection {index}: expected completed=1 retries={} excluded={expected_excluded} payload={} suspected={}, got completed={} retries={} excluded={} payload={:?} suspected={:?}",
                            u64::from(handshake_retry),
                            expected_payload,
                            expected_overlap,
                            row.completed,
                            row.retries,
                            row.excluded,
                            row.payload_bytes,
                            row.suspected_bytes,
                        ));
                    }
                }
            }
        }

        let matched = CONNECTIONS.saturating_sub(mismatches);
        let accuracy = matched as f64 * 100.0 / CONNECTIONS as f64;
        let target_pct = retransmits as f64;
        let measured_pct = if actual_payload > 0 {
            actual_suspected as f64 * 100.0 / actual_payload as f64
        } else {
            0.0
        };
        let error_pp = (measured_pct - target_pct).abs();
        println!(
            "synthetic payload overlap {label}: matched {matched}/{CONNECTIONS} ({accuracy:.2}%), target={target_pct:.3}%, measured={measured_pct:.3}%, error={error_pp:.4} pp, tolerance={TOLERANCE_PP:.2} pp, overlap_bytes={actual_suspected}/{actual_payload} expected_overlap={expected_suspected}, coverage=wrap:{wrap_count} out_of_order:{out_of_order_count} syn_retry:{handshake_retry_count} duplicate_ack:{duplicate_ack_count}"
        );
        assert_eq!(
            mismatches,
            0,
            "payload overlap {label} connection accuracy {accuracy:.2}% below tolerance 100%; samples:\n{}",
            samples.join("\n")
        );
        assert!(
            error_pp <= TOLERANCE_PP,
            "payload overlap {label} measured {measured_pct:.3}% vs target {target_pct:.3}% exceeds tolerance {TOLERANCE_PP:.2} pp"
        );
    }
}

#[cfg(test)]
mod retransmission_integration {
    use super::super::retransmission::Ranges;
    use serde::{Deserialize, Serialize};
    use std::{env, fs, path::PathBuf};

    const METADATA_ENV: &str = "NETQMON_QUALITY_RETRANSMISSION_METADATA";
    const OUTPUT_ENV: &str = "NETQMON_QUALITY_RETRANSMISSION_OUTPUT";

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Metadata {
        schema: u32,
        directions: Vec<DirectionInput>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DirectionInput {
        name: String,
        ifindex: u32,
        hook: u8,
        observations: Vec<ObservationInput>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ObservationInput {
        time_ns: u64,
        seq: u32,
        bytes: u32,
    }

    #[derive(Serialize)]
    struct Evaluation {
        schema: u32,
        directions: Vec<DirectionOutput>,
    }

    #[derive(Serialize)]
    struct DirectionOutput {
        name: String,
        ifindex: u32,
        hook: u8,
        calls: usize,
        accounted_observations: usize,
        excluded_observations: usize,
        payload_bytes: u64,
        excluded_bytes: u64,
        suspected_bytes: u64,
        overlap_bytes: Vec<Option<u64>>,
    }

    #[test]
    #[ignore = "helper for tests/integration/quality_retransmission.py with captured metadata paths"]
    fn captured_metadata_is_evaluated_with_ranges() {
        let metadata_path = PathBuf::from(
            env::var_os(METADATA_ENV).expect("set NETQMON_QUALITY_RETRANSMISSION_METADATA"),
        );
        let output_path = PathBuf::from(
            env::var_os(OUTPUT_ENV).expect("set NETQMON_QUALITY_RETRANSMISSION_OUTPUT"),
        );
        let raw = fs::read(&metadata_path).expect("read captured retransmission metadata");
        let metadata: Metadata =
            serde_json::from_slice(&raw).expect("parse captured retransmission metadata");
        assert_eq!(metadata.schema, 1, "unsupported metadata schema");
        assert!(
            !metadata.directions.is_empty(),
            "metadata must contain at least one direction"
        );

        let mut directions = Vec::with_capacity(metadata.directions.len());
        for direction in metadata.directions {
            assert!(!direction.name.is_empty(), "direction name is empty");
            assert!(
                !direction.observations.is_empty(),
                "direction {} has no observations",
                direction.name
            );
            let mut ranges = Ranges::default();
            let mut accounted_observations = 0usize;
            let mut excluded_observations = 0usize;
            let mut payload_bytes = 0u64;
            let mut excluded_bytes = 0u64;
            let mut suspected_bytes = 0u64;
            let mut overlap_bytes = Vec::with_capacity(direction.observations.len());
            for observation in &direction.observations {
                let overlap = ranges.observe(
                    observation.time_ns,
                    observation.seq,
                    observation.bytes,
                    direction.ifindex,
                    direction.hook,
                );
                overlap_bytes.push(overlap);
                match overlap {
                    Some(overlap) => {
                        accounted_observations += 1;
                        payload_bytes += u64::from(observation.bytes);
                        suspected_bytes += overlap;
                    }
                    None => {
                        excluded_observations += 1;
                        excluded_bytes += u64::from(observation.bytes);
                    }
                }
            }
            directions.push(DirectionOutput {
                name: direction.name,
                ifindex: direction.ifindex,
                hook: direction.hook,
                calls: direction.observations.len(),
                accounted_observations,
                excluded_observations,
                payload_bytes,
                excluded_bytes,
                suspected_bytes,
                overlap_bytes,
            });
        }

        let encoded = serde_json::to_vec(&Evaluation {
            schema: 1,
            directions,
        })
        .expect("encode retransmission evaluation");
        fs::write(&output_path, encoded).expect("write retransmission evaluation");
    }
}

#[test]
fn accepted_syn_data_handshake_should_not_time_out() {
    let mut s = State::default();
    let tuple = tcp_tuple(40_000);
    let up = identity([1; 16], tuple, Some(lan_prefix()), Direction::Upload);
    let down = identity([2; 16], tuple, Some(lan_prefix()), Direction::Download);
    let c = client_key(6, 40_000, 443);
    s.tcp(&tcp_event(c.clone(), SECOND, 2, 1000, 0, 12, 0), up.clone());
    s.tcp(
        &tcp_event(
            server_key(6, 443, 40_000),
            SECOND + MS,
            18,
            5000,
            1013,
            0,
            0,
        ),
        down,
    );
    s.tcp(&tcp_event(c, SECOND + 2 * MS, 16, 1013, 5001, 0, 0), up);
    s.expire(12 * SECOND);
    assert_eq!(s.windows[&[1; 16]].timeouts, 0);
    assert_eq!(s.windows[&[1; 16]].completed, 1);
    assert_eq!(s.windows[&[1; 16]].synack_ns, None);
}

#[test]
fn untracked_rst_preserves_window_capacity() {
    let mut s = State::default();
    for x in 0..super::MAX_ROWS {
        let port = 40_000 + u16::try_from(x).unwrap();
        s.tcp(
            &tcp_event(client_key(6, port, 443), SECOND, 4, 1000, 0, 0, 0),
            identity(
                (x as u128).to_be_bytes(),
                tcp_tuple(port),
                Some(lan_prefix()),
                Direction::Upload,
            ),
        );
    }
    assert!(s.tcp.is_empty());
    let id = identity(
        [255; 16],
        tcp_tuple(50_000),
        Some(lan_prefix()),
        Direction::Upload,
    );
    s.record(&id, SECOND + MS, |r| r.completed += 1);
    assert_eq!(s.totals.dropped, 0);
    assert_eq!(s.windows[&[255; 16]].completed, 1);
    assert!(s.totals.excluded > 0);
}

#[test]
fn retransmit_after_unrelated_packet() {
    let mut r = Ranges::default();
    assert_eq!(r.observe(SECOND, 1000, 100, 1, 1), Some(0));
    assert_eq!(r.observe(SECOND + 100 * MS, 1100, 100, 1, 1), Some(0));
    assert_eq!(
        r.observe(SECOND + 100 * MS + 500_000, 1000, 100, 1, 1),
        Some(100)
    );
}

#[test]
fn recent_history_overflow_stays_conservative_until_eviction_ages_out() {
    let mut ranges = Ranges::default();
    for i in 0..17u32 {
        assert_eq!(
            ranges.observe(SECOND + u64::from(i), 100 * i, 100, 1, 1),
            Some(0)
        );
    }
    assert_eq!(ranges.observe(SECOND + MS - 1, 0, 100, 1, 1), None);
    assert_eq!(ranges.observe(SECOND + MS, 0, 100, 1, 1), Some(100));
}

#[cfg(target_os = "linux")]
#[test]
fn passive_drop_sources_share_one_coverage_window() {
    use netqmon_protocol::v1::quality_observation::Detail;
    let _guard = lock_test_state();
    let saved = {
        let mut state = STATE.lock().unwrap();
        let saved = std::mem::take(&mut *state);
        state.totals.end_ns = SECOND;
        state.totals.dropped = 5;
        state.totals.coverage.rate_drops = 3;
        state.totals.coverage.window_drops = 2;
        saved
    };
    let rows = super::wire::observations("", false, false);
    let next = super::drain();
    *STATE.lock().unwrap() = saved;
    assert!(next.is_empty());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].metrics.as_ref().unwrap().dropped, 5);
    let Some(Detail::Coverage(c)) = &rows[0].detail else {
        panic!("missing coverage")
    };
    assert_eq!(c.reasons, ["event_drop"]);
    assert_eq!((c.rate_drops, c.window_drops), (3, 2));
}
