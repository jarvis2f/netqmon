#![allow(clippy::too_many_lines)]

use super::*;

use netqmon_protocol::v1::DeviceObservation;
use netqmon_storage::query::TimeWindow;

use crate::insights::InsightWindow;

const MINUTE: u64 = 60_000;
/// Minute-aligned so persisted buckets fall exactly inside the test window.
const T0: u64 = 1_700_000_040_000;

#[tokio::test]
async fn special_destinations_persist_as_internal_without_losing_traffic_or_destination() {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "special-boot".to_owned(),
            gateway_name: "special-router".to_owned(),
        })
        .unwrap();

    let mac = vec![2, 0, 0, 0, 0, 1];
    let flows = vec![
        flow(
            "192.0.2.10",
            40_001,
            "224.0.0.251",
            5_353,
            Direction::Upload,
            1_000,
            1,
            10,
            &mac,
        ),
        flow(
            "192.0.2.10",
            40_002,
            "255.255.255.255",
            67,
            Direction::Upload,
            2_000,
            2,
            20,
            &mac,
        ),
        flow(
            "fd00::10",
            40_003,
            "ff02::fb",
            5_353,
            Direction::Upload,
            3_000,
            3,
            30,
            &mac,
        ),
        flow(
            "fd00::10",
            40_004,
            "fe80::1",
            546,
            Direction::Upload,
            4_000,
            4,
            40,
            &mac,
        ),
        flow(
            "192.0.2.10",
            40_005,
            "169.254.10.1",
            123,
            Direction::Upload,
            5_000,
            5,
            50,
            &mac,
        ),
        flow(
            "192.0.2.10",
            40_006,
            "1.1.1.1",
            443,
            Direction::Upload,
            6_000,
            6,
            60,
            &mac,
        ),
    ];
    state
        .accept_batch(&TelemetryBatch {
            gateway_id: enrollment.gateway_id,
            boot_id: "special-boot".to_owned(),
            sequence: 1,
            sent_at: T0,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_observations: vec![
                DeviceObservation {
                    mac: mac.clone(),
                    ip: ip_bytes("192.0.2.10"),
                    hostname: "special-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                },
                DeviceObservation {
                    mac: mac.clone(),
                    ip: ip_bytes("fd00::10"),
                    hostname: "special-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                },
            ],
            flows,
            ..TelemetryBatch::default()
        })
        .unwrap();

    let facts = {
        let queries = state
            .traffic_queries
            .as_ref()
            .expect("traffic store")
            .lock()
            .unwrap();
        queries
            .backend
            .query_window(TimeWindow {
                from_ms: i64::try_from(T0).unwrap(),
                to_ms: i64::try_from(T0 + MINUTE).unwrap(),
            })
            .unwrap()
    };

    let upload_for = |scope: Option<FlowScope>| {
        facts
            .iter()
            .filter(|fact| scope.is_none_or(|scope| fact.scope == scope))
            .map(|fact| fact.upload_bytes)
            .sum::<u64>()
    };
    let download_for = |scope: Option<FlowScope>| {
        facts
            .iter()
            .filter(|fact| scope.is_none_or(|scope| fact.scope == scope))
            .map(|fact| fact.download_bytes)
            .sum::<u64>()
    };
    let packets_for = |scope: Option<FlowScope>| {
        facts
            .iter()
            .filter(|fact| scope.is_none_or(|scope| fact.scope == scope))
            .map(|fact| fact.packets)
            .sum::<u64>()
    };

    // Five special destinations map to Internal; only the public unicast stays Internet.
    assert_eq!(upload_for(Some(FlowScope::Internal)), 15_000);
    assert_eq!(download_for(Some(FlowScope::Internal)), 15);
    assert_eq!(packets_for(Some(FlowScope::Internal)), 150);
    assert_eq!(upload_for(Some(FlowScope::Internet)), 6_000);
    assert_eq!(download_for(Some(FlowScope::Internet)), 6);
    assert_eq!(packets_for(Some(FlowScope::Internet)), 60);

    // Accounting invariant: every byte and packet is still present in totals.
    assert_eq!(upload_for(None), 21_000);
    assert_eq!(download_for(None), 21);
    assert_eq!(packets_for(None), 210);
    assert_eq!(
        facts.iter().map(|fact| fact.flow_count).sum::<u64>(),
        6,
        "every flow must still be counted once"
    );

    // The original destination and Agent evidence are preserved, not rewritten.
    let internal_flows = flows_for_scope(&state, "scope=internal", 200).await;
    let remote_ips = internal_flows
        .iter()
        .map(|flow| flow["remote_ip"].as_str().unwrap())
        .collect::<Vec<_>>();
    for destination in [
        "224.0.0.251",
        "255.255.255.255",
        "ff02::fb",
        "fe80::1",
        "169.254.10.1",
    ] {
        assert!(
            remote_ips.contains(&destination),
            "internal flow for {destination} must keep its destination: {remote_ips:?}"
        );
    }
    assert!(
        internal_flows
            .iter()
            .all(|flow| flow["scope"] == "internal")
    );
    assert!(
        internal_flows
            .iter()
            .all(|flow| flow["destination_segment"] == "internet"),
        "the Agent's reported evidence must survive the scope mapping"
    );

    let internet_flows = flows_for_scope(&state, "scope=internet", 200).await;
    assert_eq!(internet_flows.len(), 1);
    assert_eq!(internet_flows[0]["remote_ip"], "1.1.1.1");
}

#[tokio::test]
async fn incoming_multicast_and_link_local_client_flows_persist_as_internal() {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "endpoint-boot".to_owned(),
            gateway_name: "endpoint-router".to_owned(),
        })
        .unwrap();

    let mac = vec![2, 0, 0, 0, 0, 2];
    let flows = vec![
        // Incoming multicast and broadcast sources, reported as Downloads.
        flow(
            "192.0.2.10",
            42_001,
            "239.255.255.250",
            1_900,
            Direction::Download,
            100,
            10_000,
            100,
            &mac,
        ),
        flow(
            "192.0.2.10",
            42_002,
            "224.0.0.251",
            5_353,
            Direction::Download,
            200,
            20_000,
            200,
            &mac,
        ),
        flow(
            "192.0.2.10",
            42_003,
            "255.255.255.255",
            67,
            Direction::Download,
            300,
            30_000,
            300,
            &mac,
        ),
        flow(
            "fd00::10",
            42_004,
            "ff02::fb",
            5_353,
            Direction::Download,
            400,
            40_000,
            400,
            &mac,
        ),
        flow(
            "fd00::10",
            42_005,
            "fe80::1",
            546,
            Direction::Download,
            500,
            50_000,
            500,
            &mac,
        ),
        // A link-local client talking to a public server is still Internal.
        flow(
            "fe80::20",
            42_006,
            "2001:4860:4860::8888",
            443,
            Direction::Upload,
            600,
            6_000,
            60,
            &mac,
        ),
        flow(
            "169.254.20.1",
            42_007,
            "1.1.1.1",
            443,
            Direction::Upload,
            700,
            7_000,
            70,
            &mac,
        ),
        // A normal unicast client and server remain Internet.
        flow(
            "192.0.2.10",
            42_008,
            "203.0.113.10",
            443,
            Direction::Upload,
            800,
            8_000,
            80,
            &mac,
        ),
    ];
    state
        .accept_batch(&TelemetryBatch {
            gateway_id: enrollment.gateway_id,
            boot_id: "endpoint-boot".to_owned(),
            sequence: 1,
            sent_at: T0,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_observations: ["192.0.2.10", "fd00::10", "fe80::20", "169.254.20.1"]
                .into_iter()
                .map(|ip| DeviceObservation {
                    mac: mac.clone(),
                    ip: ip_bytes(ip),
                    hostname: "endpoint-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                })
                .collect(),
            flows,
            ..TelemetryBatch::default()
        })
        .unwrap();

    let facts = {
        let queries = state
            .traffic_queries
            .as_ref()
            .expect("traffic store")
            .lock()
            .unwrap();
        queries
            .backend
            .query_window(TimeWindow {
                from_ms: i64::try_from(T0).unwrap(),
                to_ms: i64::try_from(T0 + MINUTE).unwrap(),
            })
            .unwrap()
    };
    let sum = |scope: Option<FlowScope>,
               bytes: fn(&netqmon_storage::engine::TrafficFact) -> u64| {
        facts
            .iter()
            .filter(|fact| scope.is_none_or(|scope| fact.scope == scope))
            .map(bytes)
            .sum::<u64>()
    };

    assert_eq!(
        sum(Some(FlowScope::Internal), |fact| fact.upload_bytes),
        2_800
    );
    assert_eq!(
        sum(Some(FlowScope::Internal), |fact| fact.download_bytes),
        163_000
    );
    assert_eq!(sum(Some(FlowScope::Internal), |fact| fact.packets), 1_630);
    assert_eq!(
        sum(Some(FlowScope::Internet), |fact| fact.upload_bytes),
        800
    );
    assert_eq!(
        sum(Some(FlowScope::Internet), |fact| fact.download_bytes),
        8_000
    );
    assert_eq!(sum(Some(FlowScope::Internet), |fact| fact.packets), 80);

    // Accounting invariant: all bytes and packets remain in the totals.
    assert_eq!(sum(None, |fact| fact.upload_bytes), 3_600);
    assert_eq!(sum(None, |fact| fact.download_bytes), 171_000);
    assert_eq!(sum(None, |fact| fact.packets), 1_710);
    assert_eq!(facts.iter().map(|fact| fact.flow_count).sum::<u64>(), 8);

    let internal_flows = flows_for_scope(&state, "scope=internal", 200).await;
    assert_eq!(internal_flows.len(), 7);
    let remote_ips = internal_flows
        .iter()
        .map(|flow| flow["remote_ip"].as_str().unwrap())
        .collect::<Vec<_>>();
    for remote in [
        "239.255.255.250",
        "224.0.0.251",
        "255.255.255.255",
        "ff02::fb",
        "fe80::1",
        "2001:4860:4860::8888",
        "1.1.1.1",
    ] {
        assert!(
            remote_ips.contains(&remote),
            "special flow must keep remote endpoint {remote}: {remote_ips:?}"
        );
    }
    let client_ips = internal_flows
        .iter()
        .map(|flow| flow["client_ip"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(client_ips.contains(&"fe80::20"), "{client_ips:?}");
    assert!(client_ips.contains(&"169.254.20.1"), "{client_ips:?}");

    let internet_flows = flows_for_scope(&state, "scope=internet", 200).await;
    assert_eq!(internet_flows.len(), 1);
    assert_eq!(internet_flows[0]["client_ip"], "192.0.2.10");
    assert_eq!(internet_flows[0]["remote_ip"], "203.0.113.10");
}

#[tokio::test]
async fn high_upload_alert_counts_only_internet_scope_and_includes_unknown_application() {
    let state = test_state_with_repository_rules();
    let enrollment = state
        .enroll(&EnrollRequest {
            enrollment_token: ENROLLMENT_TOKEN.to_owned(),
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            boot_id: "alert-boot".to_owned(),
            gateway_name: "alert-router".to_owned(),
        })
        .unwrap();

    let internet_mac = vec![2, 0, 0, 0, 0, 1];
    let internal_mac = vec![2, 0, 0, 0, 0, 2];
    let download_mac = vec![2, 0, 0, 0, 0, 3];
    state
        .accept_batch(&TelemetryBatch {
            gateway_id: enrollment.gateway_id,
            boot_id: "alert-boot".to_owned(),
            sequence: 1,
            sent_at: T0,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_observations: vec![
                DeviceObservation {
                    mac: internet_mac.clone(),
                    ip: ip_bytes("192.0.2.20"),
                    hostname: "internet-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                },
                DeviceObservation {
                    mac: internal_mac.clone(),
                    ip: ip_bytes("192.0.2.21"),
                    hostname: "internal-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                },
                DeviceObservation {
                    mac: download_mac.clone(),
                    ip: ip_bytes("192.0.2.22"),
                    hostname: "download-client".to_owned(),
                    last_seen_unix_ms: T0,
                    dhcp: None,
                },
            ],
            flows: vec![
                // Unclassified Internet traffic must still satisfy a device total.
                flow(
                    "192.0.2.20",
                    41_001,
                    "203.0.113.10",
                    443,
                    Direction::Upload,
                    2_000_000,
                    1_000,
                    200,
                    &internet_mac,
                ),
                // A large special-destination upload must not trip the alert.
                flow(
                    "192.0.2.21",
                    41_002,
                    "239.255.255.250",
                    1_900,
                    Direction::Upload,
                    4_000_000,
                    0,
                    400,
                    &internal_mac,
                ),
                // An incoming multicast source is special too and must stay out.
                flow(
                    "192.0.2.22",
                    41_003,
                    "224.0.0.251",
                    5_353,
                    Direction::Download,
                    3_000_000,
                    100,
                    300,
                    &download_mac,
                ),
            ],
            ..TelemetryBatch::default()
        })
        .unwrap();

    let snapshot = state.realtime_snapshot();
    let inner = state.query();
    let response = {
        let queries = state
            .traffic_queries
            .as_ref()
            .expect("traffic store")
            .lock()
            .unwrap();
        queries.insights(
            &inner,
            &snapshot,
            InsightWindow {
                from: T0,
                to: T0 + MINUTE,
                limit: 50,
            },
            30_000,
            1_000_000,
        )
    };
    drop(inner);
    let body = parse_json(response).await;
    let high_upload = body["data"]
        .as_array()
        .expect("insight list")
        .iter()
        .filter(|item| item["code"] == "traffic.high_upload")
        .collect::<Vec<_>>();

    assert_eq!(high_upload.len(), 1, "{body}");
    assert_eq!(
        high_upload[0]["affected_client"]["mac"],
        "02:00:00:00:00:01"
    );
    assert_eq!(
        high_upload[0]["params"]["upload_bytes"].as_u64(),
        Some(2_000_000),
        "only Internet egress may be summed"
    );

    // Confirm the alerting flow really is unclassified, so the predicate cannot
    // be silently excluding Unknown application traffic.
    let internet_flows = flows_for_scope(&state, "scope=internet", 50).await;
    assert_eq!(internet_flows.len(), 1);
    assert_eq!(internet_flows[0]["application"], "unknown");
}

#[allow(clippy::too_many_arguments)]
fn flow(
    client: &str,
    client_port: u16,
    remote: &str,
    remote_port: u16,
    direction: Direction,
    upload: u64,
    download: u64,
    packets: u64,
    mac: &[u8],
) -> FlowDelta {
    let client = client.parse::<IpAddr>().unwrap();
    let remote = remote.parse::<IpAddr>().unwrap();
    FlowDelta {
        ip_version: if client.is_ipv4() { 4 } else { 6 },
        protocol: 17,
        client_ip: ip_bytes(&client.to_string()),
        client_port: u32::from(client_port),
        remote_ip: ip_bytes(&remote.to_string()),
        remote_port: u32::from(remote_port),
        direction: direction as i32,
        upload_bytes: upload,
        download_bytes: download,
        packets,
        first_seen_unix_ms: T0,
        last_seen_unix_ms: T0,
        lifecycle: FlowLifecycle::Ended as i32,
        client_mac: mac.to_vec(),
        scope: FlowScope::Internet as i32,
        path_type: PathType::Forwarded as i32,
        destination_segment: "internet".to_owned(),
        ..FlowDelta::default()
    }
}

fn ip_bytes(address: &str) -> Vec<u8> {
    match address.parse::<IpAddr>().unwrap() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

async fn flows_for_scope(
    state: &CollectorState,
    scope: &str,
    limit: u16,
) -> Vec<serde_json::Value> {
    let response = internal_router(state.clone())
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/internal/flows?from={T0}&to={}&limit={limit}&{scope}",
                    T0 + MINUTE
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = parse_json(response).await;
    body["data"].as_array().cloned().unwrap_or_default()
}
