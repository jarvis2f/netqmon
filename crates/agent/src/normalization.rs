use std::fmt;
use std::net::IpAddr;

use crate::conntrack::{ConntrackContext, ConntrackEntry, FlowTuple};
use crate::flow::FlowKey;
use crate::topology::{NetworkPrefix, SegmentRole, TopologyContext};

pub type NetworkContext = TopologyContext;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
    Internal,
    Unknown,
}

impl fmt::Display for Direction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Upload => "upload",
            Self::Download => "download",
            Self::Internal => "internal",
            Self::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowScope {
    Client,
    RouterLocal,
    Internal,
    Tunnel,
    Ignored,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathType {
    Forwarded,
    RouterLocal,
    Internal,
    Tunnel,
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatInfo {
    pub source_nat: bool,
    pub destination_nat: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedFlow {
    pub client_addr: IpAddr,
    pub client_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub source_segment: Option<NetworkPrefix>,
    pub destination_segment: Option<NetworkPrefix>,
    pub direction: Direction,
    pub scope: FlowScope,
    pub path_type: PathType,
    pub nat: NatInfo,
}

#[allow(clippy::too_many_lines)]
pub fn normalize(
    key: &FlowKey,
    topology: &TopologyContext,
    conntrack: &ConntrackContext,
) -> Option<NormalizedFlow> {
    normalize_with_resolution(key, topology, conntrack).map(|(flow, _)| flow)
}

#[allow(clippy::too_many_lines)]
pub fn normalize_with_resolution(
    key: &FlowKey,
    topology: &TopologyContext,
    conntrack: &ConntrackContext,
) -> Option<(NormalizedFlow, bool)> {
    let (captured_source, captured_destination) = key.addresses()?;
    let tracked = conntrack.resolve(key);
    let resolved = tracked.is_some();
    let (source, source_port, destination, destination_port) = tracked.map_or(
        (
            captured_source,
            key.source_port,
            captured_destination,
            key.destination_port,
        ),
        |entry| original_orientation(key, entry),
    );
    let (source_segment, source_group) = topology.classify_address(source);
    let (destination_segment, destination_group) = topology.classify_address(destination);
    let source_local = topology.is_local(source);
    let destination_local = !destination_group && topology.is_local(destination);
    let source_internal = source_segment.is_some_and(|segment| segment.role.is_internal());
    let destination_internal =
        !destination_group && destination_segment.is_some_and(|segment| segment.role.is_internal());
    let source_tunnel = source_segment.is_some_and(|segment| segment.role == SegmentRole::Tunnel);
    let destination_tunnel = !destination_group
        && destination_segment.is_some_and(|segment| segment.role == SegmentRole::Tunnel);
    let source_excluded =
        source_segment.is_some_and(|segment| segment.role.is_excluded_crosstalk());
    let destination_excluded =
        destination_segment.is_some_and(|segment| segment.role.is_excluded_crosstalk());
    let nat = tracked.map_or(NatInfo::default(), |entry| NatInfo {
        source_nat: entry.source_nat,
        destination_nat: entry.destination_nat,
    });

    let (client_addr, client_port, remote_addr, remote_port, direction, scope, path_type) =
        if source_group
            || (destination_group && !(source_local || source_internal || source_tunnel))
        {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Unknown,
                FlowScope::Ignored,
                PathType::Unknown,
            )
        } else if source_local && !destination_local {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Upload,
                FlowScope::RouterLocal,
                PathType::RouterLocal,
            )
        } else if destination_local && !source_local {
            (
                destination,
                destination_port,
                source,
                source_port,
                Direction::Download,
                FlowScope::RouterLocal,
                PathType::RouterLocal,
            )
        } else if source_tunnel || destination_tunnel {
            let upload = source_tunnel;
            if upload {
                (
                    source,
                    source_port,
                    destination,
                    destination_port,
                    Direction::Upload,
                    FlowScope::Tunnel,
                    PathType::Tunnel,
                )
            } else {
                (
                    destination,
                    destination_port,
                    source,
                    source_port,
                    Direction::Download,
                    FlowScope::Tunnel,
                    PathType::Tunnel,
                )
            }
        } else if source_internal && destination_internal {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Internal,
                FlowScope::Internal,
                PathType::Internal,
            )
        } else if source_internal {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Upload,
                FlowScope::Client,
                PathType::Forwarded,
            )
        } else if destination_internal {
            (
                destination,
                destination_port,
                source,
                source_port,
                Direction::Download,
                FlowScope::Client,
                PathType::Forwarded,
            )
        } else if !source_local && !destination_local && (source_excluded || destination_excluded) {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Unknown,
                FlowScope::Ignored,
                PathType::Unknown,
            )
        } else {
            (
                source,
                source_port,
                destination,
                destination_port,
                Direction::Unknown,
                FlowScope::Unknown,
                PathType::Unknown,
            )
        };

    Some((
        NormalizedFlow {
            client_addr,
            client_port,
            remote_addr,
            remote_port,
            source_segment: source_segment.map(|segment| segment.subnet),
            destination_segment: destination_segment.map(|segment| segment.subnet),
            direction,
            scope,
            path_type,
            nat,
        },
        resolved,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConntrackOrientation {
    Original,
    Reply,
}

pub(crate) fn conntrack_orientation(
    key: &FlowKey,
    entry: &ConntrackEntry,
) -> Option<ConntrackOrientation> {
    let (captured_source, captured_destination) = key.addresses()?;
    let captured = FlowTuple {
        protocol: key.protocol,
        source: captured_source,
        source_port: key.source_port,
        destination: captured_destination,
        destination_port: key.destination_port,
    };
    let original = captured == entry.original || captured == reverse_tuple(&entry.reply);
    let reply = captured == entry.reply || captured == reverse_tuple(&entry.original);
    match (original, reply) {
        (true, false) => Some(ConntrackOrientation::Original),
        (false, true) => Some(ConntrackOrientation::Reply),
        _ => None,
    }
}

fn original_orientation(key: &FlowKey, entry: ConntrackEntry) -> (IpAddr, u16, IpAddr, u16) {
    if key.addresses().is_none() {
        return (
            entry.original.source,
            entry.original.source_port,
            entry.original.destination,
            entry.original.destination_port,
        );
    }
    if conntrack_orientation(key, &entry) == Some(ConntrackOrientation::Reply) {
        (
            entry.original.destination,
            entry.original.destination_port,
            entry.original.source,
            entry.original.source_port,
        )
    } else {
        (
            entry.original.source,
            entry.original.source_port,
            entry.original.destination,
            entry.original.destination_port,
        )
    }
}

pub(crate) fn reverse_tuple(tuple: &FlowTuple) -> FlowTuple {
    FlowTuple {
        protocol: tuple.protocol,
        source: tuple.destination,
        source_port: tuple.destination_port,
        destination: tuple.source,
        destination_port: tuple.source_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::{NetworkSegment, SegmentSource};

    #[test]
    fn standard_router_and_multi_segment_flows_do_not_depend_on_interface_direction() {
        let topology = topology();
        let upload = normalize(
            &key("192.168.2.20", 50_000, "1.1.1.1", 443),
            &topology,
            &ConntrackContext::default(),
        )
        .unwrap();
        let download = normalize(
            &key("1.1.1.1", 443, "192.168.10.20", 50_000),
            &topology,
            &ConntrackContext::default(),
        )
        .unwrap();
        assert_eq!(upload.direction, Direction::Upload);
        assert_eq!(download.direction, Direction::Download);
        assert_eq!(
            download.client_addr,
            "192.168.10.20".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn nat_uses_conntrack_original_client_and_router_local_is_separate() {
        let conntrack = ConntrackContext::parse(
            "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.2.100 dst=1.1.1.1 sport=50000 dport=443 src=1.1.1.1 dst=192.168.2.8 sport=443 dport=50000",
        );
        let flow = normalize(
            &key("192.168.2.8", 50_000, "1.1.1.1", 443),
            &topology(),
            &conntrack,
        )
        .unwrap();
        assert_eq!(flow.client_addr, "192.168.2.100".parse::<IpAddr>().unwrap());
        assert_eq!(flow.scope, FlowScope::Client);
        assert!(flow.nat.source_nat);

        let local = normalize(
            &key("192.168.2.8", 12345, "1.1.1.1", 443),
            &topology(),
            &ConntrackContext::default(),
        )
        .unwrap();
        assert_eq!(local.scope, FlowScope::RouterLocal);
    }

    #[test]
    fn redirect_reply_restores_original_client_and_destination() {
        let conntrack = ConntrackContext::parse(
            "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.2.100 dst=8.8.8.8 sport=50000 dport=443 src=192.168.2.8 dst=192.168.2.100 sport=7890 dport=50000",
        );
        let flow = normalize(
            &key("192.168.2.8", 7_890, "192.168.2.100", 50_000),
            &topology(),
            &conntrack,
        )
        .unwrap();
        assert_eq!(flow.client_addr, "192.168.2.100".parse::<IpAddr>().unwrap());
        assert_eq!(flow.remote_addr, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(flow.remote_port, 443);
        assert_eq!(flow.direction, Direction::Download);
        assert_eq!(flow.scope, FlowScope::Client);
        assert!(flow.nat.destination_nat);
    }

    #[test]
    fn ipv6_udp_redirect_reply_restores_original_tuple() {
        let conntrack = ConntrackContext::parse(
            "ipv6 2 udp 17 29 src=fd00::100 dst=2001:4860:4860::8888 sport=53000 dport=443 src=fd00::1 dst=fd00::100 sport=7891 dport=53000",
        );
        let flow = normalize(
            &ip_key("fd00::1", 7_891, "fd00::100", 53_000, 17),
            &topology(),
            &conntrack,
        )
        .unwrap();
        assert_eq!(flow.client_addr, "fd00::100".parse::<IpAddr>().unwrap());
        assert_eq!(
            flow.remote_addr,
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
        );
        assert_eq!(flow.remote_port, 443);
        assert_eq!(flow.direction, Direction::Download);
        assert_eq!(flow.scope, FlowScope::Client);
        assert!(flow.nat.destination_nat);
    }

    #[test]
    fn partial_reply_tuple_match_does_not_flip_to_reply_orientation() {
        use crate::conntrack::FlowTuple;

        let entry = ConntrackEntry {
            original: FlowTuple {
                protocol: 6,
                source: "192.168.2.100".parse().unwrap(),
                source_port: 50_000,
                destination: "1.1.1.1".parse().unwrap(),
                destination_port: 443,
            },
            reply: FlowTuple {
                protocol: 6,
                source: "1.1.1.1".parse().unwrap(),
                source_port: 443,
                destination: "192.168.2.100".parse().unwrap(),
                destination_port: 50_000,
            },
            source_nat: false,
            destination_nat: false,
        };
        let captured = key("203.0.113.5", 1_234, "192.168.2.100", 50_000);
        assert_eq!(
            original_orientation(&captured, entry),
            (
                entry.original.source,
                entry.original.source_port,
                entry.original.destination,
                entry.original.destination_port,
            )
        );
    }

    #[test]
    fn reverse_conntrack_tuples_match_the_opposite_orientation() {
        use crate::conntrack::FlowTuple;

        let entry = ConntrackEntry {
            original: FlowTuple {
                protocol: 6,
                source: "192.168.2.100".parse().unwrap(),
                source_port: 50_000,
                destination: "198.51.100.1".parse().unwrap(),
                destination_port: 443,
            },
            reply: FlowTuple {
                protocol: 6,
                source: "203.0.113.9".parse().unwrap(),
                source_port: 8443,
                destination: "192.168.2.100".parse().unwrap(),
                destination_port: 50_000,
            },
            source_nat: false,
            destination_nat: true,
        };
        let post_dnat = key("192.168.2.100", 50_000, "203.0.113.9", 8_443);
        assert_eq!(
            original_orientation(&post_dnat, entry),
            (
                entry.original.source,
                entry.original.source_port,
                entry.original.destination,
                entry.original.destination_port,
            )
        );
        let pre_snat_reply = key("198.51.100.1", 443, "192.168.2.100", 50_000);
        assert_eq!(
            original_orientation(&pre_snat_reply, entry),
            (
                entry.original.destination,
                entry.original.destination_port,
                entry.original.source,
                entry.original.source_port,
            )
        );
    }

    #[test]
    fn tproxy_preserved_tuple_needs_no_proxy_specific_metadata() {
        let flow = normalize(
            &key("8.8.8.8", 443, "192.168.2.100", 50_000),
            &topology(),
            &ConntrackContext::default(),
        )
        .unwrap();
        assert_eq!(flow.client_addr, "192.168.2.100".parse::<IpAddr>().unwrap());
        assert_eq!(flow.remote_addr, "8.8.8.8".parse::<IpAddr>().unwrap());
        assert_eq!(flow.direction, Direction::Download);
        assert_eq!(flow.scope, FlowScope::Client);
    }

    #[test]
    fn tunnel_and_internal_paths_are_explicit() {
        let topology = topology();
        let tunnel = normalize(
            &key("10.10.10.5", 1, "1.1.1.1", 2),
            &topology,
            &ConntrackContext::default(),
        )
        .unwrap();
        let internal = normalize(
            &key("192.168.2.5", 1, "192.168.10.5", 2),
            &topology,
            &ConntrackContext::default(),
        )
        .unwrap();
        assert_eq!(tunnel.scope, FlowScope::Tunnel);
        assert_eq!(internal.scope, FlowScope::Internal);
    }

    #[test]
    fn broadcast_destinations_and_group_sources_do_not_create_clients() {
        let mut topology = topology();
        topology
            .add_interface_address("198.51.100.254".parse().unwrap(), 31)
            .unwrap();
        let conntrack = ConntrackContext::default();

        for (source, destination) in [
            ("198.51.100.42", "192.168.2.255"),
            ("192.168.2.255", "192.168.2.10"),
            ("255.255.255.255", "192.168.2.10"),
            ("224.0.0.251", "192.168.2.10"),
            ("ff02::fb", "fd00::10"),
        ] {
            let flow = normalize(
                &ip_key(source, 4000, destination, 5353, 17),
                &topology,
                &conntrack,
            )
            .unwrap();
            assert_eq!(flow.scope, FlowScope::Ignored, "{source} -> {destination}");
        }

        let broadcast = normalize(
            &ip_key("192.168.2.10", 4000, "192.168.2.255", 5353, 17),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(
            broadcast.client_addr,
            "192.168.2.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(broadcast.direction, Direction::Upload);
        assert_eq!(broadcast.scope, FlowScope::Client);

        let point_to_point = normalize(
            &key("198.51.100.255", 4000, "203.0.113.10", 443),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(point_to_point.scope, FlowScope::Client);
    }

    #[test]
    fn ignores_wan_and_explicitly_ignored_crosstalk_while_preserving_client_and_unknown_flows() {
        let mut topology = topology();
        topology.snapshot.segments.push(NetworkSegment {
            subnet: "192.168.216.0/24".parse().unwrap(),
            interface: Some("eth1".to_owned()),
            role: SegmentRole::Wan,
            source: SegmentSource::InterfaceAddress,
            confidence: 70,
        });
        topology.snapshot.segments.push(NetworkSegment {
            subnet: "10.99.0.0/24".parse().unwrap(),
            interface: None,
            role: SegmentRole::Ignore,
            source: SegmentSource::Config,
            confidence: 100,
        });
        topology.snapshot.segments.push(NetworkSegment {
            subnet: "192.168.2.200/32".parse().unwrap(),
            interface: None,
            role: SegmentRole::Ignore,
            source: SegmentSource::Config,
            confidence: 100,
        });

        let conntrack = ConntrackContext::default();

        // Shared-bridge WAN crosstalk (WAN -> WAN, WAN -> multicast/broadcast, WAN -> Internet)
        for (src, dst) in [
            ("192.168.216.83", "192.168.216.1"),
            ("192.168.216.83", "224.0.0.251"),
            ("192.168.216.83", "255.255.255.255"),
            ("192.168.216.83", "1.1.1.1"),
            ("10.99.0.5", "8.8.8.8"),
            ("192.168.2.200", "1.1.1.1"),
            ("10.77.0.5", "239.255.255.250"),
            ("0.0.0.0", "255.255.255.255"),
            ("fe80::1", "ff02::fb"),
        ] {
            let flow = normalize(&key(src, 51830, dst, 443), &topology, &conntrack).unwrap();
            assert_eq!(flow.scope, FlowScope::Ignored, "{src} -> {dst}");
            assert_eq!(flow.direction, Direction::Unknown, "{src} -> {dst}");
        }

        // LAN client communicating with a host in the WAN subnet remains a normal Client flow.
        let lan_to_wan = normalize(
            &key("192.168.2.10", 51000, "192.168.216.83", 443),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(lan_to_wan.scope, FlowScope::Client);
        assert_eq!(lan_to_wan.direction, Direction::Upload);

        let wan_to_lan = normalize(
            &key("192.168.216.83", 443, "192.168.2.10", 51000),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(wan_to_lan.scope, FlowScope::Client);
        assert_eq!(wan_to_lan.direction, Direction::Download);

        let lan_multicast = normalize(
            &key("192.168.2.10", 5353, "224.0.0.251", 5353),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(lan_multicast.scope, FlowScope::Client);

        // Unconfigured third-party subnets remain Unknown for topology visibility.
        let unknown = normalize(
            &key("10.77.0.5", 50000, "1.1.1.1", 443),
            &topology,
            &conntrack,
        )
        .unwrap();
        assert_eq!(unknown.scope, FlowScope::Unknown);
        assert_eq!(unknown.direction, Direction::Unknown);
    }

    fn topology() -> TopologyContext {
        let mut topology = TopologyContext::default();
        topology
            .snapshot
            .local_addresses
            .push("192.168.2.8".parse().unwrap());
        topology
            .snapshot
            .local_addresses
            .push("fd00::1".parse().unwrap());
        for (subnet, role) in [
            ("192.168.2.0/24", SegmentRole::Lan),
            ("192.168.10.0/24", SegmentRole::RoutedLan),
            ("192.168.8.0/21", SegmentRole::RoutedLan),
            ("10.10.10.0/24", SegmentRole::Tunnel),
            ("fd00::/64", SegmentRole::Lan),
        ] {
            topology.snapshot.segments.push(NetworkSegment {
                subnet: subnet.parse().unwrap(),
                interface: None,
                role,
                source: SegmentSource::Config,
                confidence: 100,
            });
        }
        topology
    }

    fn key(source: &str, source_port: u16, destination: &str, destination_port: u16) -> FlowKey {
        ip_key(source, source_port, destination, destination_port, 6)
    }

    fn ip_key(
        source: &str,
        source_port: u16,
        destination: &str,
        destination_port: u16,
        protocol: u8,
    ) -> FlowKey {
        let source = source.parse::<IpAddr>().unwrap();
        let destination = destination.parse::<IpAddr>().unwrap();
        let mut source_address = [0; 16];
        let mut destination_address = [0; 16];
        let ip_version = match (source, destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                source_address[..4].copy_from_slice(&source.octets());
                destination_address[..4].copy_from_slice(&destination.octets());
                4
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                source_address.copy_from_slice(&source.octets());
                destination_address.copy_from_slice(&destination.octets());
                6
            }
            _ => panic!("source and destination address families must match"),
        };
        FlowKey {
            ip_version,
            protocol,
            direction: 0,
            hook: 0,
            ifindex: 1,
            source_address,
            destination_address,
            source_port,
            destination_port,
        }
    }
}
