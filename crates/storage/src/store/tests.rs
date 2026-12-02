use super::*;
use crate::dictionary::{Dictionary, DictionaryKind, InMemoryDictionary};

use netqmon_protocol::v1::FlowLifecycle;

const MINUTE_MS: i32 = 60_000;

fn window(from_ms: i64, to_ms: i64) -> TimeWindow {
    TimeWindow { from_ms, to_ms }
}

fn fact(bucket_start_ms: i64, upload_bytes: u64) -> TrafficFact {
    TrafficFact {
        gateway_id: GatewayId(1),
        scope: FlowScope::Internet,
        direction: Direction::Upload,
        protocol: 6,
        ip_version: IpVersion::V4,
        device_id: DeviceId::UNIDENTIFIED,
        application_id: ApplicationId(1),
        category_id: CategoryId(1),
        organization_id: OrganizationId(1),
        protocol_id: ProtocolId(1),
        domain_id: DomainId(1),
        remote_ip_id: RemoteIpId(1),
        upload_bytes,
        download_bytes: 0,
        packets: u64::from(upload_bytes > 0),
        flow_count: u64::from(upload_bytes > 0),
        bucket_start_ms,
        bucket_ms: MINUTE_MS,
    }
}

fn session(started_at_ms: u64, last_seen_at_ms: u64) -> FlowSessionFact {
    FlowSessionFact {
        key: FlowSessionKey {
            gateway_id: GatewayId(1),
            ip_version: IpVersion::V4,
            protocol: 6,
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 50_000,
            remote_ip: "198.51.100.20".parse().unwrap(),
            remote_port: 443,
            direction: Direction::Upload,
            started_at_ms,
        },
        policy_flow: None,
        scope: FlowScope::Internet,
        last_seen_at_ms,
        ended_at_ms: None,
        lifecycle: FlowLifecycle::Active,
        device_id: DeviceId::UNIDENTIFIED,
        application_id: ApplicationId(1),
        category_id: CategoryId(1),
        organization_id: OrganizationId(1),
        protocol_id: ProtocolId(1),
        domain_id: DomainId(1),
        upload_bytes: 100,
        download_bytes: 0,
        packets: 1,
        revision: 1,
    }
}

#[test]
fn fact_append_and_window_query_is_half_open() {
    let mut store = InMemoryStore::default();
    let minute = i64::from(MINUTE_MS);
    store
        .append_facts(&[fact(0, 10), fact(minute, 20), fact(2 * minute, 30)])
        .unwrap();
    store
        .append_facts(&[TrafficFact {
            upload_bytes: 0,
            download_bytes: 40,
            ..fact(minute, 1)
        }])
        .unwrap();

    let rows = store
        .query_facts(window(minute, 2 * minute), FactDimension::Total)
        .unwrap();
    assert_eq!(
        rows,
        [FactRow {
            key: FactKey::Total,
            upload_bytes: 20,
            download_bytes: 40,
            packets: 2,
            flow_count: 2,
        }]
    );
    for empty in [
        window(minute, minute),
        window(2 * minute, minute),
        window(1, minute),
    ] {
        assert!(
            store
                .query_facts(empty, FactDimension::Total)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn zero_byte_lifecycle_does_not_increment_flow_count() {
    let mut store = InMemoryStore::default();
    store
        .append_facts(&[
            TrafficFact {
                flow_count: 3,
                packets: 3,
                ..fact(0, 100)
            },
            TrafficFact {
                flow_count: 1,
                ..fact(0, 0)
            },
            TrafficFact {
                flow_count: 1,
                packets: 1,
                ..fact(0, 0)
            },
        ])
        .unwrap();
    let rows = store
        .query_facts(window(0, 60_000), FactDimension::Total)
        .unwrap();
    assert_eq!(
        rows,
        [FactRow {
            key: FactKey::Total,
            upload_bytes: 100,
            download_bytes: 0,
            packets: 4,
            flow_count: 4,
        }]
    );

    let lifecycle = FlowSessionFact {
        upload_bytes: 0,
        packets: 0,
        lifecycle: FlowLifecycle::Ended,
        ..session(10, 20)
    };
    store.append_sessions(&[lifecycle]).unwrap();
    assert_eq!(store.unique_session_count(window(0, 60_000)).unwrap(), 0);
}

#[test]
fn reused_five_tuple_creates_distinct_sessions() {
    let mut store = InMemoryStore::default();
    let first = session(1_000, 1_500);
    let reused = FlowSessionFact {
        upload_bytes: 200,
        application_id: ApplicationId(2),
        ..session(2_000, 2_500)
    };
    store
        .append_sessions(&[first.clone(), reused.clone()])
        .unwrap();
    let late_end = FlowSessionFact {
        ended_at_ms: Some(1_500),
        lifecycle: FlowLifecycle::Ended,
        revision: 2,
        ..first.clone()
    };
    store
        .append_sessions(std::slice::from_ref(&late_end))
        .unwrap();

    assert_eq!(store.unique_session_count(window(1_000, 2_000)).unwrap(), 1);
    assert_eq!(store.unique_session_count(window(1_000, 3_000)).unwrap(), 2);
    assert_eq!(store.sessions[&first.key], late_end);
    assert_eq!(store.sessions[&reused.key], reused);

    let other_gateway = FlowSessionFact {
        key: FlowSessionKey {
            gateway_id: GatewayId(2),
            ..reused.key
        },
        ..reused
    };
    store.append_sessions(&[other_gateway]).unwrap();
    assert_eq!(store.unique_session_count(window(1_000, 3_000)).unwrap(), 3);
}

#[test]
fn unknown_and_protocol_dimensions_are_orthogonal() {
    let dict = InMemoryDictionary::default();
    let unknown_app = ApplicationId(dict.intern(DictionaryKind::Application, "unknown"));
    let youtube = ApplicationId(dict.intern(DictionaryKind::Application, "youtube"));
    let tls = ProtocolId(dict.intern(DictionaryKind::Protocol, "tls"));
    let quic = ProtocolId(dict.intern(DictionaryKind::Protocol, "quic"));
    let unknown_protocol = ProtocolId(dict.intern(DictionaryKind::Protocol, "unknown"));
    let mut store = InMemoryStore::default();
    store
        .append_facts(&[
            TrafficFact {
                application_id: unknown_app,
                protocol_id: unknown_protocol,
                ..fact(0, 10_000)
            },
            TrafficFact {
                application_id: unknown_app,
                protocol_id: tls,
                ..fact(0, 30_000)
            },
            TrafficFact {
                application_id: youtube,
                protocol_id: quic,
                ..fact(0, 60_000)
            },
        ])
        .unwrap();
    let rank = |dim| {
        store
            .query_facts(window(0, 60_000), dim)
            .unwrap()
            .into_iter()
            .map(|row| (row.key, row.total_bytes()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rank(FactDimension::Application),
        [
            (FactKey::Application(youtube), 60_000),
            (FactKey::Application(unknown_app), 40_000)
        ]
    );
    assert_eq!(
        rank(FactDimension::Protocol),
        [
            (FactKey::Protocol(quic), 60_000),
            (FactKey::Protocol(tls), 30_000),
            (FactKey::Protocol(unknown_protocol), 10_000)
        ]
    );
    assert_eq!(
        rank(FactDimension::ApplicationProtocol),
        [
            (FactKey::ApplicationProtocol(youtube, quic), 60_000),
            (FactKey::ApplicationProtocol(unknown_app, tls), 30_000),
            (
                FactKey::ApplicationProtocol(unknown_app, unknown_protocol),
                10_000
            ),
        ]
    );
}

#[test]
fn unique_session_count_deduplicates_across_buckets() {
    let mut store = InMemoryStore::default();
    let minute = i64::from(MINUTE_MS);
    store
        .append_facts(&[fact(0, 100), fact(minute, 200)])
        .unwrap();
    let first = session(1_000, 20_000);
    let second = FlowSessionFact {
        last_seen_at_ms: 80_000,
        upload_bytes: 300,
        packets: 2,
        revision: 2,
        ..first.clone()
    };
    store
        .append_sessions(&[first.clone(), second.clone(), first.clone(), second])
        .unwrap();
    let both = window(0, 2 * minute);

    assert_eq!(
        store.query_facts(both, FactDimension::Total).unwrap()[0].flow_count,
        2
    );
    assert_eq!(store.unique_session_count(both).unwrap(), 1);
    assert_eq!(store.unique_session_count(window(0, minute)).unwrap(), 1);
    assert_eq!(
        store
            .unique_session_count(window(minute, 2 * minute))
            .unwrap(),
        1
    );
    assert_eq!(
        store.unique_session_count(window(80_000, 80_001)).unwrap(),
        1
    );
    assert_eq!(
        store
            .unique_session_count(window(80_001, 2 * minute))
            .unwrap(),
        0
    );
    assert_eq!(
        store.unique_session_count(window(minute, minute)).unwrap(),
        0
    );
    assert_eq!(store.sessions[&first.key].upload_bytes, 300);
}

#[test]
fn flush_is_idempotent() {
    let mut store = InMemoryStore::default();
    let window = window(0, i64::from(MINUTE_MS));
    store.flush().unwrap();
    store.append_facts(&[fact(0, 100)]).unwrap();
    store.append_sessions(&[session(1_000, 20_000)]).unwrap();
    let rows = store.query_facts(window, FactDimension::Total).unwrap();
    for _ in 0..2 {
        store.flush().unwrap();
        assert_eq!(
            store.query_facts(window, FactDimension::Total).unwrap(),
            rows
        );
        assert_eq!(store.unique_session_count(window).unwrap(), 1);
    }
}
