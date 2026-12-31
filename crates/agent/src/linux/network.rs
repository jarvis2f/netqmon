use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use netlink_packet_core::{
    NLM_F_DUMP, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteType},
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use nix::ifaddrs::getifaddrs;
use nix::net::if_::if_indextoname;

use super::neighbor;
use crate::config::{AgentConfig, PlatformConfig};
use crate::platform;
use crate::topology::{
    InterfaceInfo, NetworkPrefix, NetworkSegment, RouteInfo, SegmentRole, SegmentSource,
    TopologyContext, TopologyMode, TopologySnapshot,
};

pub(crate) fn discover(config: &AgentConfig) -> Result<TopologyContext, String> {
    let interfaces = discover_interfaces()?;
    let routes = discover_routes();
    let local_addresses = interfaces
        .iter()
        .flat_map(|interface| interface.addresses.iter().map(|(address, _)| *address))
        .collect::<Vec<_>>();
    let mut neighbors = neighbor::discover_all()
        .unwrap_or_default()
        .into_iter()
        .map(|entry| entry.ip)
        .collect::<Vec<_>>();
    neighbors.sort_unstable();
    neighbors.dedup();
    let gateways = routes
        .iter()
        .filter_map(|route| route.gateway)
        .collect::<Vec<_>>();
    let offload = platform::detect_offload(&config.platform);
    let flow_offloading = offload.software;
    let flow_offloading_hw = offload.hardware;
    let nat = offload.nat;
    let mut snapshot = TopologySnapshot {
        ipv4_forwarding: read_bool("/proc/sys/net/ipv4/ip_forward").unwrap_or(false),
        ipv6_forwarding: read_bool("/proc/sys/net/ipv6/conf/all/forwarding").unwrap_or(false),
        ipv4_default_route: routes
            .iter()
            .any(|route| route.destination == "0.0.0.0/0".parse().expect("valid prefix")),
        ipv6_default_route: routes
            .iter()
            .any(|route| route.destination == "::/0".parse().expect("valid prefix")),
        icmp_redirects: read_redirects(&config.interface),
        interfaces,
        routes,
        gateways,
        neighbors,
        local_addresses,
        nat,
        flow_offloading,
        flow_offloading_hw,
        ..TopologySnapshot::default()
    };
    snapshot.infer_mode(&config.interface);
    snapshot.segments = infer_segments(config, &snapshot)?;
    snapshot.finish_health();
    Ok(TopologyContext { snapshot })
}

pub(crate) fn discover_routes() -> Vec<RouteInfo> {
    match discover_routes_netlink() {
        Ok(routes) if !routes.is_empty() => routes,
        _ => discover_routes_procfs(),
    }
}

fn discover_routes_procfs() -> Vec<RouteInfo> {
    let mut routes = parse_ipv4_routes(&fs::read_to_string("/proc/net/route").unwrap_or_default());
    routes.extend(parse_ipv6_routes(
        &fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default(),
    ));
    routes
}

fn discover_routes_netlink() -> Result<Vec<RouteInfo>, String> {
    collect_netlink_routes(dump_netlink_routes, |ifindex| {
        if_indextoname(ifindex)
            .ok()
            .and_then(|name| name.into_string().ok())
    })
}

fn collect_netlink_routes<D, L>(mut dump: D, mut ifname_lookup: L) -> Result<Vec<RouteInfo>, String>
where
    D: FnMut(AddressFamily) -> Result<Vec<RouteMessage>, String>,
    L: FnMut(u32) -> Option<String>,
{
    let mut routes = Vec::new();
    let mut succeeded = false;
    let mut last_error = None;
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        match dump(family) {
            Ok(messages) => {
                succeeded = true;
                for message in messages {
                    routes.extend(parse_netlink_route_message(&message, &mut ifname_lookup));
                }
            }
            Err(error) => {
                last_error = Some(error);
            }
        }
    }
    if !succeeded {
        return Err(last_error.unwrap_or_else(|| "netlink route dump failed".to_owned()));
    }
    routes.sort_by(|left, right| {
        (
            left.interface.as_str(),
            left.destination.to_string(),
            left.gateway.map(|ip| ip.to_string()),
        )
            .cmp(&(
                right.interface.as_str(),
                right.destination.to_string(),
                right.gateway.map(|ip| ip.to_string()),
            ))
    });
    routes.dedup();
    Ok(routes)
}

fn dump_netlink_routes(family: AddressFamily) -> Result<Vec<RouteMessage>, String> {
    let mut socket = Socket::new(NETLINK_ROUTE).map_err(|error| error.to_string())?;
    socket.bind_auto().map_err(|error| error.to_string())?;
    socket
        .connect(&SocketAddr::new(0, 0))
        .map_err(|error| error.to_string())?;

    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_DUMP | NLM_F_REQUEST;
    header.sequence_number = 1;
    let mut message = RouteMessage::default();
    message.header.address_family = family;
    let mut request = NetlinkMessage::new(
        header,
        NetlinkPayload::from(RouteNetlinkMessage::GetRoute(message)),
    );
    request.finalize();
    let mut bytes = vec![0; request.header.length as usize];
    request.serialize(&mut bytes);
    socket.send(&bytes, 0).map_err(|error| error.to_string())?;

    let mut entries = Vec::new();
    'responses: loop {
        let (datagram, _) = socket.recv_from_full().map_err(|error| error.to_string())?;
        let mut offset = 0;
        while offset < datagram.len() {
            let message: NetlinkMessage<RouteNetlinkMessage> =
                NetlinkMessage::deserialize(&datagram[offset..])
                    .map_err(|error| error.to_string())?;
            let length = message.header.length as usize;
            if length == 0 || offset + length > datagram.len() {
                return Err("kernel returned an invalid netlink route message length".to_owned());
            }
            match message.payload {
                NetlinkPayload::Done(_) => break 'responses,
                NetlinkPayload::Error(error) if error.raw_code() != 0 => {
                    return Err(format!("kernel rejected route dump: {error}"));
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                    if entries.len() >= 65_536 {
                        return Err("route dump exceeds entry limit".to_owned());
                    }
                    entries.push(route);
                }
                _ => {}
            }
            offset += (length + 3) & !3;
        }
    }
    Ok(entries)
}

fn route_address_to_ip(address: &RouteAddress) -> Option<IpAddr> {
    match address {
        RouteAddress::Inet(ip) => Some(IpAddr::V4(*ip)),
        RouteAddress::Inet6(ip) => Some(IpAddr::V6(*ip)),
        _ => None,
    }
}

fn parse_netlink_route_message(
    message: &RouteMessage,
    mut ifname_lookup: impl FnMut(u32) -> Option<String>,
) -> Vec<RouteInfo> {
    if message.header.kind != RouteType::Unicast {
        return Vec::new();
    }
    let table_id = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or_else(|| u32::from(message.header.table));
    // Skip RT_TABLE_LOCAL (255).
    if table_id == 255 {
        return Vec::new();
    }

    let destination_ip = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(address) => route_address_to_ip(address),
            _ => None,
        })
        .or_else(|| {
            if message.header.destination_prefix_length != 0 {
                return None;
            }
            match message.header.address_family {
                AddressFamily::Inet => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                AddressFamily::Inet6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                _ => None,
            }
        });
    let Some(destination_ip) = destination_ip else {
        return Vec::new();
    };
    let Ok(destination) =
        NetworkPrefix::new(destination_ip, message.header.destination_prefix_length)
    else {
        return Vec::new();
    };

    let mut routes = Vec::new();
    let multipath = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::MultiPath(hops) => Some(hops),
            _ => None,
        });
    if let Some(hops) = multipath {
        for hop in hops {
            let Some(interface) = ifname_lookup(hop.interface_index) else {
                continue;
            };
            if interface == "lo" {
                continue;
            }
            let gateway = hop
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Gateway(address) => route_address_to_ip(address),
                    _ => None,
                })
                .filter(|address| !address.is_unspecified());
            routes.push(RouteInfo {
                destination,
                gateway,
                interface,
            });
        }
        return routes;
    }

    let oif = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        });
    let Some(interface) = oif.and_then(ifname_lookup) else {
        return Vec::new();
    };
    if interface == "lo" {
        return Vec::new();
    }
    let gateway = message
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Gateway(address) => route_address_to_ip(address),
            _ => None,
        })
        .filter(|address| !address.is_unspecified());
    routes.push(RouteInfo {
        destination,
        gateway,
        interface,
    });
    routes
}

pub(crate) fn candidate_capture_interfaces() -> Vec<String> {
    let Ok(interfaces) = discover_interfaces() else {
        return Vec::new();
    };
    let mut candidates = interfaces
        .into_iter()
        .filter(|interface| interface.name != "lo")
        .map(|interface| {
            let kind = if interface.is_bridge {
                "bridge"
            } else if interface.is_tunnel {
                "tunnel"
            } else if interface.name.contains('.') {
                "vlan"
            } else {
                "nic"
            };
            let addrs = interface
                .addresses
                .iter()
                .filter(|(ip, _)| !ip.is_loopback() && !is_link_local(*ip))
                .map(|(ip, prefix)| format!("{ip}/{prefix}"))
                .collect::<Vec<_>>();
            if addrs.is_empty() {
                format!("{} ({kind})", interface.name)
            } else {
                format!("{} ({kind}: {})", interface.name, addrs.join(", "))
            }
        })
        .collect::<Vec<_>>();
    candidates.sort();
    candidates
}

fn discover_interfaces() -> Result<Vec<InterfaceInfo>, String> {
    let mut interfaces = BTreeMap::<String, Vec<(IpAddr, u8)>>::new();
    for entry in getifaddrs().map_err(|error| error.to_string())? {
        let Some(address) = entry.address.and_then(sockaddr_ip) else {
            continue;
        };
        let Some(netmask) = entry.netmask.and_then(sockaddr_ip) else {
            continue;
        };
        let Some(prefix) = prefix_length(netmask) else {
            continue;
        };
        interfaces
            .entry(entry.interface_name)
            .or_default()
            .push((address, prefix));
    }
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                interfaces.entry(name.to_owned()).or_default();
            }
        }
    }
    Ok(interfaces
        .into_iter()
        .map(|(name, addresses)| {
            let sys = Path::new("/sys/class/net").join(&name);
            InterfaceInfo {
                is_bridge: sys.join("bridge").exists(),
                is_tunnel: is_tunnel_name(&name) || sys.join("tun_flags").exists(),
                name,
                addresses,
            }
        })
        .collect())
}

fn infer_segments(
    config: &AgentConfig,
    snapshot: &TopologySnapshot,
) -> Result<Vec<NetworkSegment>, String> {
    let openwrt = fs::read_to_string("/etc/config/network").ok();
    infer_segments_with_openwrt(config, snapshot, openwrt.as_deref())
}

fn infer_segments_with_openwrt(
    config: &AgentConfig,
    snapshot: &TopologySnapshot,
    openwrt_networks: Option<&str>,
) -> Result<Vec<NetworkSegment>, String> {
    let openwrt = openwrt_networks
        .map(parse_openwrt_networks)
        .unwrap_or_default();
    let default_interfaces = snapshot
        .routes
        .iter()
        .filter(|route| route.destination.prefix_length == 0)
        .map(|route| route.interface.as_str())
        .collect::<Vec<_>>();
    let mut segments = Vec::new();
    let is_wan = |name: &str| {
        (default_interfaces.contains(&name)
            || (!config.interfaces.iter().any(|interface| interface == name)
                && openwrt.wan_devices.iter().any(|device| device == name)))
            && !(snapshot.mode == TopologyMode::OneArmRouter && name == config.interface)
    };
    for interface in &snapshot.interfaces {
        for (address, prefix) in &interface.addresses {
            if address.is_loopback() || address.is_unspecified() || is_link_local(*address) {
                continue;
            }
            let role = if interface.is_tunnel {
                SegmentRole::Tunnel
            } else if is_wan(&interface.name) {
                SegmentRole::Wan
            } else if config.interfaces.iter().any(|name| name == &interface.name) {
                SegmentRole::Lan
            } else {
                SegmentRole::Unknown
            };
            upsert_segment(
                &mut segments,
                NetworkSegment {
                    subnet: NetworkPrefix::new(*address, *prefix)
                        .map_err(|error| error.to_string())?,
                    interface: Some(interface.name.clone()),
                    role,
                    source: SegmentSource::InterfaceAddress,
                    confidence: 70,
                },
            );
        }
    }
    for route in &snapshot.routes {
        if route.destination.prefix_length == 0 {
            // Link-local prefixes are interface-scoped. Only the identified
            // upstream next hop is evidence of a WAN address.
            if is_wan(&route.interface)
                && !config.interfaces.contains(&route.interface)
                && !snapshot
                    .interfaces
                    .iter()
                    .any(|interface| interface.name == route.interface && interface.is_tunnel)
                && let Some(IpAddr::V6(gateway)) = route.gateway
                && gateway.is_unicast_link_local()
            {
                upsert_segment(
                    &mut segments,
                    NetworkSegment {
                        subnet: NetworkPrefix {
                            network: gateway.into(),
                            prefix_length: 128,
                        },
                        interface: Some(route.interface.clone()),
                        role: SegmentRole::Wan,
                        source: SegmentSource::KernelRoute,
                        confidence: 85,
                    },
                );
            }
            continue;
        }
        if route.destination.prefix_length <= 1
            || route.destination.network.is_loopback()
            || route.destination.network.is_multicast()
            || is_link_local(route.destination.network)
        {
            continue;
        }
        let interface = snapshot
            .interfaces
            .iter()
            .find(|interface| interface.name == route.interface);
        let role = if interface.is_some_and(|interface| interface.is_tunnel) {
            SegmentRole::Tunnel
        } else if is_wan(&route.interface) && route.gateway.is_none() {
            SegmentRole::Wan
        } else if config
            .interfaces
            .iter()
            .any(|name| name == &route.interface)
            && route.gateway.is_none()
        {
            SegmentRole::Lan
        } else if route.gateway.is_some() {
            SegmentRole::RoutedLan
        } else {
            SegmentRole::Unknown
        };
        upsert_segment(
            &mut segments,
            NetworkSegment {
                subnet: route.destination,
                interface: Some(route.interface.clone()),
                role,
                source: SegmentSource::KernelRoute,
                confidence: 85,
            },
        );
    }
    merge_openwrt_segments(&mut segments, snapshot, openwrt.segments);
    for configured in &config.topology_networks {
        upsert_segment(
            &mut segments,
            NetworkSegment {
                subnet: configured.subnet.parse()?,
                interface: configured.interface.clone(),
                role: configured.role.parse()?,
                source: SegmentSource::Config,
                confidence: 100,
            },
        );
    }
    Ok(segments)
}

fn merge_openwrt_segments(
    segments: &mut Vec<NetworkSegment>,
    snapshot: &TopologySnapshot,
    openwrt_networks: Vec<NetworkSegment>,
) {
    let has_live_topology = !snapshot.interfaces.is_empty() || !snapshot.routes.is_empty();
    for segment in openwrt_networks {
        if has_live_topology
            && !segments
                .iter()
                .any(|existing| existing.subnet == segment.subnet)
        {
            continue;
        }
        upsert_segment(segments, segment);
    }
}

fn parse_openwrt_subnet(address: &str, netmask: Option<&str>) -> Option<NetworkPrefix> {
    let subnet = if address.contains('/') {
        address.parse().ok()
    } else {
        let address = address.parse::<IpAddr>().ok()?;
        let mask = netmask
            .and_then(|mask| mask.parse::<IpAddr>().ok())
            .filter(|mask| mask.is_ipv4() == address.is_ipv4())?;
        let length = prefix_length(mask)?;
        NetworkPrefix::new(address, length).ok()
    }?;
    if subnet.network.is_loopback()
        || subnet.network.is_unspecified()
        || is_link_local(subnet.network)
    {
        return None;
    }
    Some(subnet)
}

fn has_openwrt_role_token(name: &str, role: &str) -> bool {
    name.split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .any(|token| {
            token == role
                || token
                    .strip_prefix(role)
                    .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
        })
}

#[derive(Default)]
struct OpenWrtNetworks {
    segments: Vec<NetworkSegment>,
    wan_devices: Vec<String>,
}

fn parse_openwrt_networks(contents: &str) -> OpenWrtNetworks {
    #[derive(Default)]
    struct Section {
        active: bool,
        name: String,
        device: Option<String>,
        addresses: Vec<String>,
        netmask: Option<String>,
        protocol: Option<String>,
        disabled: bool,
    }
    fn finish(section: &Section, output: &mut OpenWrtNetworks) {
        if !section.active || section.disabled {
            return;
        }
        let name = section.name.to_ascii_lowercase();
        let is_wireguard = section
            .protocol
            .as_deref()
            .is_some_and(|proto| proto.eq_ignore_ascii_case("wireguard"));
        let device = section
            .device
            .clone()
            .or_else(|| (is_wireguard && !section.name.is_empty()).then(|| section.name.clone()));
        let role = if is_wireguard || device.as_deref().is_some_and(is_tunnel_name) {
            SegmentRole::Tunnel
        } else if has_openwrt_role_token(&name, "wan") {
            SegmentRole::Wan
        } else if has_openwrt_role_token(&name, "lan") {
            SegmentRole::Lan
        } else {
            SegmentRole::Unknown
        };
        if role == SegmentRole::Wan
            && let Some(device) = device.as_ref()
        {
            output.wan_devices.push(device.clone());
        }
        for address in &section.addresses {
            let Some(subnet) = parse_openwrt_subnet(address, section.netmask.as_deref()) else {
                continue;
            };
            output.segments.push(NetworkSegment {
                subnet,
                interface: device.clone(),
                role,
                source: SegmentSource::OpenWrt,
                confidence: 90,
            });
        }
    }
    let mut output = OpenWrtNetworks::default();
    let mut section = Section::default();
    for line in contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
    {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.first() == Some(&"config") {
            finish(&section, &mut output);
            section = if fields.get(1) == Some(&"interface") {
                Section {
                    active: true,
                    name: fields.get(2).map_or(String::new(), |value| {
                        value.trim_matches(['\'', '"']).to_owned()
                    }),
                    ..Section::default()
                }
            } else {
                Section::default()
            };
        } else if section.active
            && matches!(fields.first(), Some(&"option" | &"list"))
            && fields.len() >= 3
        {
            let value = fields[2].trim_matches(['\'', '"']).to_owned();
            match fields[1] {
                "device" | "ifname" => section.device = Some(value),
                "ipaddr" | "ip6addr" | "addresses" => section.addresses.push(value),
                "netmask" => section.netmask = Some(value),
                "proto" => section.protocol = Some(value),
                "disabled" => {
                    section.disabled = matches!(
                        value.to_ascii_lowercase().as_str(),
                        "1" | "on" | "true" | "yes" | "enabled"
                    );
                }
                _ => {}
            }
        }
    }
    finish(&section, &mut output);
    output
}

fn upsert_segment(segments: &mut Vec<NetworkSegment>, mut candidate: NetworkSegment) {
    if let Some(existing) = segments
        .iter_mut()
        .find(|segment| segment.subnet == candidate.subnet)
    {
        if candidate.source == SegmentSource::Config {
            if candidate.interface.is_none() {
                candidate.interface.clone_from(&existing.interface);
            }
            *existing = candidate;
        } else if candidate.source == SegmentSource::OpenWrt {
            if existing.interface.is_none() {
                existing.interface.clone_from(&candidate.interface);
            }
            if candidate.role != SegmentRole::Unknown
                && (existing.role == SegmentRole::Unknown
                    || (candidate.role == SegmentRole::Tunnel && existing.role != SegmentRole::Wan))
            {
                existing.role = candidate.role;
            }
        } else if candidate.role == SegmentRole::Unknown && existing.role != SegmentRole::Unknown {
            if existing.interface.is_none() {
                existing.interface = candidate.interface;
            }
        } else if candidate.source >= existing.source {
            if candidate.interface.is_none() {
                candidate.interface.clone_from(&existing.interface);
            }
            *existing = candidate;
        }
    } else {
        segments.push(candidate);
    }
}

fn parse_ipv4_routes(contents: &str) -> Vec<RouteInfo> {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 8 {
                return None;
            }
            let destination = ipv4_from_proc_hex(fields[1])?;
            let gateway = ipv4_from_proc_hex(fields[2]).filter(|address| !address.is_unspecified());
            let mask = ipv4_from_proc_hex(fields[7])?;
            let prefix = prefix_length(IpAddr::V4(mask))?;
            Some(RouteInfo {
                destination: NetworkPrefix::new(IpAddr::V4(destination), prefix).ok()?,
                gateway: gateway.map(IpAddr::V4),
                interface: fields[0].to_owned(),
            })
        })
        .collect()
}

fn parse_ipv6_routes(contents: &str) -> Vec<RouteInfo> {
    contents
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 10 {
                return None;
            }
            let flags = u32::from_str_radix(fields[8], 16).ok()?;
            if fields[9] == "lo" || flags & 0x200 != 0 {
                return None;
            }
            let destination = ipv6_from_hex(fields[0])?;
            let prefix = u8::from_str_radix(fields[1], 16).ok()?;
            let gateway = ipv6_from_hex(fields[4]).filter(|address| !address.is_unspecified());
            Some(RouteInfo {
                destination: NetworkPrefix::new(IpAddr::V6(destination), prefix).ok()?,
                gateway: gateway.map(IpAddr::V6),
                interface: fields[9].to_owned(),
            })
        })
        .collect()
}

fn ipv4_from_proc_hex(value: &str) -> Option<Ipv4Addr> {
    let bytes = u32::from_str_radix(value, 16).ok()?.to_le_bytes();
    Some(Ipv4Addr::from(bytes))
}

fn ipv6_from_hex(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

fn sockaddr_ip(address: nix::sys::socket::SockaddrStorage) -> Option<IpAddr> {
    if let Some(address) = address.as_sockaddr_in() {
        Some(IpAddr::V4(address.ip()))
    } else {
        address
            .as_sockaddr_in6()
            .map(|address| IpAddr::V6(address.ip()))
    }
}

fn prefix_length(netmask: IpAddr) -> Option<u8> {
    let (mask, bits) = match netmask {
        IpAddr::V4(address) => (u128::from(u32::from(address)), 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    };
    let prefix = mask.count_ones() as u8;
    let expected = if prefix == 0 {
        0
    } else if prefix == 128 {
        u128::MAX
    } else {
        ((1_u128 << prefix) - 1) << (bits - prefix)
    };
    (mask == expected).then_some(prefix)
}

fn read_bool(path: &str) -> Option<bool> {
    match fs::read_to_string(path).ok()?.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn read_redirects(interface: &str) -> Option<bool> {
    effective_send_redirects(
        read_bool("/proc/sys/net/ipv4/conf/all/send_redirects"),
        read_bool(&format!(
            "/proc/sys/net/ipv4/conf/{interface}/send_redirects"
        )),
    )
}

fn effective_send_redirects(all: Option<bool>, interface: Option<bool>) -> Option<bool> {
    match (all, interface) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

pub(crate) fn flow_offloading_disabled(platform_config: &PlatformConfig) -> bool {
    let offload = platform::detect_offload_only(platform_config);
    offload.software == Some(false) && offload.hardware == Some(false)
}

#[cfg(test)]
fn parse_offloading(contents: &str) -> (Option<bool>, Option<bool>) {
    platform::parse_openwrt_offloading(contents)
}

fn is_tunnel_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "tun",
        "utun",
        "tap",
        "wg",
        "gre",
        "sit",
        "ip6tnl",
        "vxlan",
        "tailscale",
        "zt",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn is_link_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capturing_wan_keeps_router_connected_networks_external() {
        let config = AgentConfig {
            interface: "lan0".to_owned(),
            interfaces: vec!["lan0".to_owned(), "wan0".to_owned()],
            ..AgentConfig::default()
        };
        for (address, prefix, default) in [
            ("198.18.1.254", 24, "0.0.0.0/0"),
            ("fd70:1020:121::254", 64, "::/0"),
        ] {
            let subnet = NetworkPrefix::new(address.parse().unwrap(), prefix).unwrap();
            let snapshot = TopologySnapshot {
                mode: TopologyMode::Router,
                interfaces: vec![InterfaceInfo {
                    name: "wan0".to_owned(),
                    addresses: vec![(address.parse().unwrap(), prefix)],
                    is_bridge: false,
                    is_tunnel: false,
                }],
                routes: vec![
                    RouteInfo {
                        destination: default.parse().unwrap(),
                        gateway: None,
                        interface: "wan0".to_owned(),
                    },
                    RouteInfo {
                        destination: subnet,
                        gateway: None,
                        interface: "wan0".to_owned(),
                    },
                ],
                ..TopologySnapshot::default()
            };
            let segments = infer_segments(&config, &snapshot).unwrap();
            let segment = segments
                .iter()
                .find(|segment| segment.subnet == subnet)
                .unwrap();
            assert_eq!(segment.role, SegmentRole::Wan);
            assert!(!segment.role.is_internal());
        }
    }

    #[test]
    fn one_arm_default_interface_keeps_connected_lan() {
        let config = AgentConfig {
            interface: "one0".to_owned(),
            interfaces: vec!["one0".to_owned()],
            ..AgentConfig::default()
        };
        for (subnet, default) in [
            ("198.18.0.0/24", "0.0.0.0/0"),
            ("fd70:1020:120::/64", "::/0"),
        ] {
            let subnet = subnet.parse().unwrap();
            let snapshot = TopologySnapshot {
                mode: TopologyMode::OneArmRouter,
                routes: vec![
                    RouteInfo {
                        destination: default.parse().unwrap(),
                        gateway: None,
                        interface: "one0".to_owned(),
                    },
                    RouteInfo {
                        destination: subnet,
                        gateway: None,
                        interface: "one0".to_owned(),
                    },
                ],
                ..TopologySnapshot::default()
            };
            let segments = infer_segments(&config, &snapshot).unwrap();
            assert_eq!(
                segments
                    .iter()
                    .find(|segment| segment.subnet == subnet)
                    .unwrap()
                    .role,
                SegmentRole::Lan
            );
        }
    }

    #[test]
    fn parses_ipv4_and_ipv6_default_and_routed_subnets() {
        let v4 = parse_ipv4_routes(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nbr-lan 00000000 0102A8C0 0003 0 0 0 00000000 0 0 0\nbr-lan 000AA8C0 00000000 0001 0 0 0 00FFFFFF 0 0 0",
        );
        assert_eq!(v4[0].gateway, Some("192.168.2.1".parse().unwrap()));
        assert_eq!(v4[1].destination.to_string(), "192.168.10.0/24");
        let v6 = parse_ipv6_routes(
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000000 00000000 00000000 00000001 eth0",
        );
        assert_eq!(v6[0].destination.to_string(), "::/0");
    }

    #[test]
    fn recognizes_both_openwrt_offload_switches() {
        assert_eq!(
            parse_offloading("option flow_offloading '1'\noption flow_offloading_hw '0'"),
            (Some(true), Some(false))
        );
    }

    #[test]
    fn effective_redirects_follow_linux_all_or_interface_semantics() {
        assert_eq!(
            effective_send_redirects(Some(true), Some(false)),
            Some(true)
        );
        assert_eq!(
            effective_send_redirects(Some(false), Some(true)),
            Some(true)
        );
        assert_eq!(
            effective_send_redirects(Some(false), Some(false)),
            Some(false)
        );
    }

    #[test]
    fn effective_redirects_are_unknown_when_a_false_input_is_missing() {
        assert_eq!(effective_send_redirects(Some(false), None), None);
        assert_eq!(effective_send_redirects(None, Some(false)), None);
        assert_eq!(effective_send_redirects(None, None), None);
    }

    #[test]
    fn missing_openwrt_offload_switches_use_firewall4_disabled_defaults() {
        assert_eq!(
            parse_offloading("config defaults\n"),
            (Some(false), Some(false))
        );
        assert_eq!(
            parse_offloading("config defaults\noption flow_offloading 'unknown'\n"),
            (None, Some(false))
        );
    }

    #[test]
    fn parses_openwrt_lan_and_tunnel_networks() {
        let networks = parse_openwrt_networks(
            "config interface 'lan'\n option device 'br-lan'\n option ipaddr '192.168.2.8'\n option netmask '255.255.255.0'\nconfig interface 'vpn'\n option proto 'wireguard'\n option ipaddr '10.10.10.1/24'",
        ).segments;
        assert_eq!(networks[0].role, SegmentRole::Lan);
        assert_eq!(networks[1].role, SegmentRole::Tunnel);
        assert!(
            networks
                .iter()
                .all(|network| network.source == SegmentSource::OpenWrt)
        );
    }

    fn multi_lan_router_snapshot() -> TopologySnapshot {
        TopologySnapshot {
            mode: TopologyMode::Router,
            interfaces: vec![
                InterfaceInfo {
                    name: "eth2".to_owned(),
                    addresses: vec![("192.168.68.8".parse().unwrap(), 23)],
                    is_bridge: false,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "eth4".to_owned(),
                    addresses: vec![("192.168.18.2".parse().unwrap(), 23)],
                    is_bridge: false,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "eth7".to_owned(),
                    addresses: vec![("203.0.113.2".parse().unwrap(), 24)],
                    is_bridge: false,
                    is_tunnel: false,
                },
            ],
            routes: vec![
                RouteInfo {
                    destination: "0.0.0.0/0".parse().unwrap(),
                    gateway: Some("203.0.113.1".parse().unwrap()),
                    interface: "eth7".to_owned(),
                },
                RouteInfo {
                    destination: "192.168.68.0/23".parse().unwrap(),
                    gateway: None,
                    interface: "eth2".to_owned(),
                },
                RouteInfo {
                    destination: "192.168.18.0/23".parse().unwrap(),
                    gateway: None,
                    interface: "eth4".to_owned(),
                },
                RouteInfo {
                    destination: "192.168.77.0/24".parse().unwrap(),
                    gateway: Some("192.168.68.1".parse().unwrap()),
                    interface: "eth2".to_owned(),
                },
            ],
            local_addresses: vec![
                "192.168.68.8".parse().unwrap(),
                "192.168.18.2".parse().unwrap(),
                "203.0.113.2".parse().unwrap(),
            ],
            ipv4_forwarding: true,
            ipv4_default_route: true,
            ..TopologySnapshot::default()
        }
    }

    fn ipv4_flow_key(
        src: &str,
        sport: u16,
        dst: &str,
        dport: u16,
        hook: u8,
    ) -> crate::flow::FlowKey {
        let mut source_address = [0; 16];
        let mut destination_address = [0; 16];
        source_address[..4].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
        destination_address[..4].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        crate::flow::FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook,
            ifindex: 2,
            source_address,
            destination_address,
            source_port: sport,
            destination_port: dport,
        }
    }

    fn wire_bytes_for_flow(
        topology: &TopologyContext,
        key: crate::flow::FlowKey,
        bytes: u64,
    ) -> (
        crate::normalization::NormalizedFlow,
        netqmon_protocol::v1::FlowDelta,
    ) {
        let conntrack = crate::conntrack::ConntrackContext::default();
        let normalized = crate::normalization::normalize(&key, topology, &conntrack).unwrap();
        let wire = crate::telemetry::flow_delta(
            &crate::flow::FlowDelta {
                key,
                policy_flow_id: None,
                packets: 10,
                bytes,
                counters: crate::flow::FlowCounters::default(),
            },
            &normalized,
            None,
            1_700_000_000_000,
        );
        (normalized, wire)
    }

    const MULTI_LAN_OPENWRT: &str = r"
config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'

config interface 'lan'
    option device 'br-lan'
    option proto 'static'
    option ipaddr '192.168.99.1'
    option netmask '255.255.255.0'
    option disabled '1'

config interface 'SGS_GUEST_QD'
    option device 'eth2'
    option proto 'static'
    option ipaddr '192.168.68.8'
    option netmask '255.255.254.0'

config interface 'SGS_GUEST_HD'
    option device 'eth4'
    option proto 'static'
    option ipaddr '192.168.18.2'
    option netmask '255.255.254.0'

config route
    option interface 'SGS_GUEST_QD'
    option target '192.168.77.0'
    option netmask '255.255.255.0'
    option gateway '192.168.68.1'

config interface 'ISP_UPLINK'
    option device 'eth7'
    option proto 'static'
    option ipaddr '203.0.113.2'
    option netmask '255.255.255.0'
";

    #[test]
    fn custom_openwrt_lan_names_do_not_downgrade_observed_lan_or_drop_downloads() {
        use crate::normalization::{Direction, FlowScope};

        let config = AgentConfig {
            interface: "eth1".to_owned(),
            interfaces: vec![
                "eth1".to_owned(),
                "eth2".to_owned(),
                "eth3".to_owned(),
                "eth4".to_owned(),
            ],
            ..AgentConfig::default()
        };
        let mut snapshot = multi_lan_router_snapshot();
        snapshot.segments =
            infer_segments_with_openwrt(&config, &snapshot, Some(MULTI_LAN_OPENWRT)).unwrap();
        let topology = TopologyContext { snapshot };

        let qd = topology.segment("192.168.68.100".parse().unwrap()).unwrap();
        assert_eq!(qd.subnet.to_string(), "192.168.68.0/23");
        assert_eq!(qd.role, SegmentRole::Lan);
        assert_eq!(qd.interface.as_deref(), Some("eth2"));

        let hd = topology.segment("192.168.18.50".parse().unwrap()).unwrap();
        assert_eq!(hd.subnet.to_string(), "192.168.18.0/23");
        assert_eq!(hd.role, SegmentRole::Lan);
        assert_eq!(hd.interface.as_deref(), Some("eth4"));

        let wan = topology.segment("203.0.113.99".parse().unwrap()).unwrap();
        assert_eq!(wan.role, SegmentRole::Wan);
        assert!(
            topology.segment("192.168.99.10".parse().unwrap()).is_none(),
            "disabled OpenWrt lan interface should not be registered"
        );

        let (upload, upload_wire) = wire_bytes_for_flow(
            &topology,
            ipv4_flow_key("192.168.68.100", 50_000, "1.1.1.1", 443, 0),
            1_000,
        );
        assert_eq!(upload.direction, Direction::Upload);
        assert_eq!(upload.scope, FlowScope::Client);
        assert_eq!(
            upload.client_addr,
            "192.168.68.100".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            (upload_wire.upload_bytes, upload_wire.download_bytes),
            (1_000, 0)
        );

        let (download, download_wire) = wire_bytes_for_flow(
            &topology,
            ipv4_flow_key("1.1.1.1", 443, "192.168.68.100", 50_000, 1),
            5_000,
        );
        assert_eq!(download.direction, Direction::Download);
        assert_eq!(download.scope, FlowScope::Client);
        assert_eq!(
            download.client_addr,
            "192.168.68.100".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            (download_wire.upload_bytes, download_wire.download_bytes),
            (0, 5_000)
        );

        let (hd_download, hd_download_wire) = wire_bytes_for_flow(
            &topology,
            ipv4_flow_key("8.8.8.8", 443, "192.168.18.50", 51_000, 1),
            8_000,
        );
        assert_eq!(hd_download.direction, Direction::Download);
        assert_eq!(
            hd_download.client_addr,
            "192.168.18.50".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            (
                hd_download_wire.upload_bytes,
                hd_download_wire.download_bytes
            ),
            (0, 8_000)
        );
    }

    #[test]
    fn openwrt_parser_isolates_non_interface_sections_and_skips_disabled_and_loopback() {
        let networks = parse_openwrt_networks(
            r"
config interface 'loopback'
    option device 'lo'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'

config interface 'GUEST_LAN'
    option device 'eth2'
    option ipaddr '192.168.68.8'
    option netmask '255.255.254.0'

config route
    option interface 'GUEST_LAN'
    option target '192.168.77.0'
    option netmask '255.255.255.0'
    option gateway '192.168.68.1'

config interface 'disabled_lan'
    option device 'br-lan'
    option ipaddr '192.168.99.1'
    option netmask '255.255.255.0'
    option disabled '1'

config interface 'WAN6'
    option device 'eth7'
    option ip6addr '2001:db8:1::1/64'
",
        )
        .segments;
        assert_eq!(networks.len(), 2);
        assert_eq!(networks[0].subnet.to_string(), "192.168.68.0/23");
        assert_eq!(networks[0].role, SegmentRole::Lan);
        assert_eq!(networks[1].subnet.to_string(), "2001:db8:1::/64");
        assert_eq!(networks[1].role, SegmentRole::Wan);
    }

    #[test]
    fn inactive_openwrt_lan_is_ignored_and_config_override_still_wins() {
        let config = AgentConfig {
            interface: "eth2".to_owned(),
            interfaces: vec!["eth2".to_owned(), "eth4".to_owned()],
            topology_networks: vec![crate::config::ConfiguredNetwork {
                subnet: "192.168.18.0/23".to_owned(),
                role: "unknown".to_owned(),
                interface: None,
            }],
            ..AgentConfig::default()
        };
        let snapshot = multi_lan_router_snapshot();
        let openwrt = r"
config interface 'lan'
    option device 'br-lan'
    option ipaddr '192.168.99.1'
    option netmask '255.255.255.0'

config interface 'guest_lan'
    option ifname 'eth0'
    option ipaddr '192.168.68.8'
    option netmask '255.255.254.0'
";
        let segments = infer_segments_with_openwrt(&config, &snapshot, Some(openwrt)).unwrap();
        assert!(
            !segments
                .iter()
                .any(|segment| segment.subnet.to_string() == "192.168.99.0/24"),
            "stopped OpenWrt br-lan with no live address or route should not be registered"
        );
        let qd = segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "192.168.68.0/23")
            .unwrap();
        assert_eq!(qd.role, SegmentRole::Lan);
        assert_eq!(qd.interface.as_deref(), Some("eth2"));
        let hd = segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "192.168.18.0/23")
            .unwrap();
        assert_eq!(hd.role, SegmentRole::Unknown);
        assert_eq!(hd.source, SegmentSource::Config);
        assert_eq!(hd.interface.as_deref(), Some("eth4"));
    }

    #[test]
    fn ipv6_wan_inference_handles_declared_devices_and_scoped_next_hops() {
        let config = AgentConfig::default();
        let mut snapshot = TopologySnapshot {
            interfaces: vec![
                InterfaceInfo {
                    name: "eth1".into(),
                    addresses: vec![
                        ("fd00:216::1".parse().unwrap(), 64),
                        ("2001:db8:216::1".parse().unwrap(), 64),
                        ("fe80::2".parse().unwrap(), 64),
                    ],
                    is_bridge: false,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "br-lan".into(),
                    addresses: vec![("fd00:3::1".parse().unwrap(), 64)],
                    is_bridge: true,
                    is_tunnel: false,
                },
            ],
            ..TopologySnapshot::default()
        };
        let openwrt = "config interface 'wan6'\n option device 'eth1'\n option proto 'dhcpv6'";
        snapshot.segments = infer_segments_with_openwrt(&config, &snapshot, Some(openwrt)).unwrap();
        let context = TopologyContext {
            snapshot: snapshot.clone(),
        };
        assert!(context.is_excluded_device_address("fd00:216::83".parse().unwrap()));
        assert!(context.is_excluded_device_address("2001:db8:216::83".parse().unwrap()));
        assert!(!context.is_excluded_device_address("fd00:3::83".parse().unwrap()));
        assert!(!context.is_excluded_device_address("fe80::1".parse().unwrap()));

        snapshot.routes.push(RouteInfo {
            destination: "::/0".parse().unwrap(),
            gateway: Some("fe80::1".parse().unwrap()),
            interface: "eth1".into(),
        });
        snapshot.segments = infer_segments_with_openwrt(&config, &snapshot, None).unwrap();
        let context = TopologyContext {
            snapshot: snapshot.clone(),
        };
        assert!(context.is_excluded_device_address("fe80::1".parse().unwrap()));
        assert!(!context.is_excluded_device_address("fe80::83".parse().unwrap()));

        snapshot.routes[0].interface = "br-lan".into();
        snapshot.mode = TopologyMode::OneArmRouter;
        snapshot.segments = infer_segments_with_openwrt(&config, &snapshot, None).unwrap();
        let context = TopologyContext { snapshot };
        assert!(!context.is_excluded_device_address("fe80::1".parse().unwrap()));
    }

    #[test]
    fn configured_ignore_network_registers_and_overrides_inferred_segment() {
        let config = AgentConfig {
            interface: "eth2".to_owned(),
            interfaces: vec!["eth2".to_owned(), "eth4".to_owned()],
            topology_networks: vec![
                crate::config::ConfiguredNetwork {
                    subnet: "192.168.18.0/23".to_owned(),
                    role: "ignore".to_owned(),
                    interface: None,
                },
                crate::config::ConfiguredNetwork {
                    subnet: "10.99.0.0/24".to_owned(),
                    role: "ignore".to_owned(),
                    interface: None,
                },
            ],
            ..AgentConfig::default()
        };
        let snapshot = multi_lan_router_snapshot();
        let segments = infer_segments_with_openwrt(&config, &snapshot, None).unwrap();
        let overridden = segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "192.168.18.0/23")
            .unwrap();
        assert_eq!(overridden.role, SegmentRole::Ignore);
        assert_eq!(overridden.source, SegmentSource::Config);

        let added = segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "10.99.0.0/24")
            .unwrap();
        assert_eq!(added.role, SegmentRole::Ignore);
        assert_eq!(added.source, SegmentSource::Config);
    }

    #[test]
    fn openwrt_heuristics_preserve_kernel_wan_one_arm_lan_and_address_family() {
        let router_config = AgentConfig {
            interface: "eth2".to_owned(),
            interfaces: vec!["eth2".to_owned()],
            ..AgentConfig::default()
        };
        let router_snapshot = multi_lan_router_snapshot();
        let router_openwrt = r"
config interface 'VLAN100'
    option device 'eth7'
    option ipaddr '203.0.113.2'
    option netmask '255.255.255.0'
";
        let router_segments =
            infer_segments_with_openwrt(&router_config, &router_snapshot, Some(router_openwrt))
                .unwrap();
        let wan = router_segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "203.0.113.0/24")
            .unwrap();
        assert_eq!(wan.role, SegmentRole::Wan);

        let one_arm_config = AgentConfig {
            interface: "eth0".to_owned(),
            interfaces: vec!["eth0".to_owned()],
            ..AgentConfig::default()
        };
        let one_arm_snapshot = TopologySnapshot {
            mode: TopologyMode::OneArmRouter,
            interfaces: vec![InterfaceInfo {
                name: "eth0".to_owned(),
                addresses: vec![("192.168.2.8".parse().unwrap(), 24)],
                is_bridge: false,
                is_tunnel: false,
            }],
            routes: vec![
                RouteInfo {
                    destination: "0.0.0.0/0".parse().unwrap(),
                    gateway: Some("192.168.2.1".parse().unwrap()),
                    interface: "eth0".to_owned(),
                },
                RouteInfo {
                    destination: "192.168.2.0/24".parse().unwrap(),
                    gateway: None,
                    interface: "eth0".to_owned(),
                },
            ],
            ..TopologySnapshot::default()
        };
        let one_arm_openwrt = r"
config interface 'wan'
    option device 'eth0'
    option ipaddr '192.168.2.8'
    option netmask '255.255.255.0'
";
        let one_arm_segments =
            infer_segments_with_openwrt(&one_arm_config, &one_arm_snapshot, Some(one_arm_openwrt))
                .unwrap();
        let one_arm_lan = one_arm_segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "192.168.2.0/24")
            .unwrap();
        assert_eq!(one_arm_lan.role, SegmentRole::Lan);

        let dual_stack = parse_openwrt_networks(
            r"
config interface 'lan'
    option device 'br-lan'
    option ipaddr '192.168.10.1'
    option netmask '255.255.255.0'
    option ip6addr 'fd00:1234:5678::1'
    list ip6addr 'fd00:1234:5678::1/64'
",
        )
        .segments;
        assert_eq!(dual_stack.len(), 2);
        assert_eq!(dual_stack[0].subnet.to_string(), "192.168.10.0/24");
        assert_eq!(dual_stack[1].subnet.to_string(), "fd00:1234:5678::/64");
    }

    #[test]
    fn uppercase_wg_and_utun_and_openwrt_wireguard_addresses_classify_as_tunnel() {
        assert!(is_tunnel_name("WG"));
        assert!(is_tunnel_name("WG0"));
        assert!(is_tunnel_name("utun"));
        assert!(is_tunnel_name("utun0"));
        assert!(!is_tunnel_name("eth1"));
        assert!(!is_tunnel_name("br-lan"));
        assert!(!is_tunnel_name("wlp3s0"));

        let openwrt = r"
config interface 'WG'
    option proto 'wireguard'
    list addresses '192.168.67.8/24'
    list addresses 'fd00:67::1/64'
";
        let parsed = parse_openwrt_networks(openwrt).segments;
        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().all(|seg| seg.role == SegmentRole::Tunnel));
        assert!(
            parsed
                .iter()
                .all(|seg| seg.interface.as_deref() == Some("WG"))
        );
        assert!(
            parsed
                .iter()
                .any(|seg| seg.subnet.to_string() == "192.168.67.0/24")
        );
        assert!(
            parsed
                .iter()
                .any(|seg| seg.subnet.to_string() == "fd00:67::/64")
        );

        let config = AgentConfig {
            interface: "eth1".to_owned(),
            interfaces: vec!["eth1".to_owned(), "eth2".to_owned()],
            ..AgentConfig::default()
        };
        let mut snapshot = multi_lan_router_snapshot();
        snapshot.interfaces.push(InterfaceInfo {
            name: "corp_vpn".to_owned(),
            addresses: vec![("192.168.67.8".parse().unwrap(), 24)],
            is_bridge: false,
            is_tunnel: false,
        });
        let corp_openwrt = r"
config interface 'corp_vpn'
    option proto 'wireguard'
    list addresses '192.168.67.8/24'
";
        let segments = infer_segments_with_openwrt(&config, &snapshot, Some(corp_openwrt)).unwrap();
        let tunnel = segments
            .iter()
            .find(|segment| segment.subnet.to_string() == "192.168.67.0/24")
            .unwrap();
        assert_eq!(tunnel.role, SegmentRole::Tunnel);
        assert_eq!(tunnel.interface.as_deref(), Some("corp_vpn"));

        let wg_wan = parse_openwrt_networks(
            r"
config interface 'corp_wan'
    option proto 'wireguard'
    list addresses '10.66.0.1/24'
",
        )
        .segments;
        assert_eq!(wg_wan.len(), 1);
        assert_eq!(wg_wan[0].role, SegmentRole::Tunnel);
        assert_eq!(wg_wan[0].interface.as_deref(), Some("corp_wan"));
    }

    #[test]
    fn parses_netlink_routes_across_policy_tables_ipv6_and_ecmp() {
        use netlink_packet_route::route::RouteNextHop;

        let names = |ifindex: u32| -> Option<String> {
            match ifindex {
                1 => Some("lo".to_owned()),
                2 => Some("eth0".to_owned()),
                3 => Some("eth1".to_owned()),
                4 => Some("br0".to_owned()),
                _ => None,
            }
        };

        // Main table IPv4 default route via eth0
        let mut main_v4 = RouteMessage::default();
        main_v4.header.address_family = AddressFamily::Inet;
        main_v4.header.kind = RouteType::Unicast;
        main_v4.header.table = 254;
        main_v4.header.destination_prefix_length = 0;
        main_v4.attributes = vec![
            RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(203, 0, 113, 1))),
            RouteAttribute::Oif(2),
        ];
        let parsed = parse_netlink_route_message(&main_v4, names);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].destination.to_string(), "0.0.0.0/0");
        assert_eq!(parsed[0].interface, "eth0");
        assert_eq!(parsed[0].gateway, Some("203.0.113.1".parse().unwrap()));

        // Secondary policy table (table 100) default route via eth1 (multi-WAN)
        let mut wan2_v4 = RouteMessage::default();
        wan2_v4.header.address_family = AddressFamily::Inet;
        wan2_v4.header.kind = RouteType::Unicast;
        wan2_v4.header.destination_prefix_length = 0;
        wan2_v4.attributes = vec![
            RouteAttribute::Table(100),
            RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(198, 51, 100, 1))),
            RouteAttribute::Oif(3),
        ];
        let parsed_wan2 = parse_netlink_route_message(&wan2_v4, names);
        assert_eq!(parsed_wan2.len(), 1);
        assert_eq!(parsed_wan2[0].interface, "eth1");

        // ECMP multipath IPv4 default route across eth0 + eth1
        let mut hop1 = RouteNextHop::default();
        hop1.interface_index = 2;
        hop1.attributes = vec![RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(
            203, 0, 113, 1,
        )))];
        let mut hop2 = RouteNextHop::default();
        hop2.interface_index = 3;
        hop2.attributes = vec![RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(
            198, 51, 100, 1,
        )))];
        let mut ecmp = RouteMessage::default();
        ecmp.header.address_family = AddressFamily::Inet;
        ecmp.header.kind = RouteType::Unicast;
        ecmp.header.table = 254;
        ecmp.header.destination_prefix_length = 0;
        ecmp.attributes = vec![RouteAttribute::MultiPath(vec![hop1, hop2])];
        let parsed_ecmp = parse_netlink_route_message(&ecmp, names);
        assert_eq!(parsed_ecmp.len(), 2);
        assert_eq!(parsed_ecmp[0].interface, "eth0");
        assert_eq!(parsed_ecmp[1].interface, "eth1");

        // IPv6 default route via eth0
        let mut v6 = RouteMessage::default();
        v6.header.address_family = AddressFamily::Inet6;
        v6.header.kind = RouteType::Unicast;
        v6.header.table = 254;
        v6.header.destination_prefix_length = 0;
        v6.attributes = vec![
            RouteAttribute::Gateway(RouteAddress::Inet6(
                "2001:db8::1".parse::<Ipv6Addr>().unwrap(),
            )),
            RouteAttribute::Oif(2),
        ];
        let parsed_v6 = parse_netlink_route_message(&v6, names);
        assert_eq!(parsed_v6.len(), 1);
        assert_eq!(parsed_v6[0].destination.to_string(), "::/0");

        // Local table (255) is skipped
        let mut local = RouteMessage::default();
        local.header.address_family = AddressFamily::Inet;
        local.header.kind = RouteType::Local;
        local.header.table = 255;
        local.attributes = vec![RouteAttribute::Oif(4)];
        assert!(parse_netlink_route_message(&local, names).is_empty());

        // Verify multi-WAN routes mark both eth0 and eth1 as WAN and TOML config still overrides
        let mut config = AgentConfig {
            interface: "br0".to_owned(),
            interfaces: vec!["br0".to_owned()],
            ..AgentConfig::default()
        };
        config
            .topology_networks
            .push(crate::config::ConfiguredNetwork {
                subnet: "198.51.100.0/24".to_owned(),
                role: "ignore".to_owned(),
                interface: Some("eth1".to_owned()),
            });
        let snapshot = TopologySnapshot {
            mode: TopologyMode::Router,
            interfaces: vec![
                InterfaceInfo {
                    name: "br0".to_owned(),
                    addresses: vec![("10.0.0.1".parse().unwrap(), 24)],
                    is_bridge: true,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "eth0".to_owned(),
                    addresses: vec![("203.0.113.2".parse().unwrap(), 24)],
                    is_bridge: false,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "eth1".to_owned(),
                    addresses: vec![("198.51.100.2".parse().unwrap(), 24)],
                    is_bridge: false,
                    is_tunnel: false,
                },
            ],
            routes: vec![parsed[0].clone(), parsed_wan2[0].clone()],
            ..TopologySnapshot::default()
        };
        let segments = infer_segments_with_openwrt(&config, &snapshot, None).unwrap();
        assert_eq!(
            segments
                .iter()
                .find(|s| s.subnet.to_string() == "203.0.113.0/24")
                .unwrap()
                .role,
            SegmentRole::Wan
        );
        assert_eq!(
            segments
                .iter()
                .find(|s| s.subnet.to_string() == "198.51.100.0/24")
                .unwrap()
                .role,
            SegmentRole::Ignore
        );
    }

    #[test]
    fn netlink_route_parser_rejects_missing_dst_for_nonzero_prefix_and_tolerates_ipv6_disabled() {
        let names = |ifindex: u32| match ifindex {
            2 => Some("eth0".to_owned()),
            _ => None,
        };

        let mut malformed = RouteMessage::default();
        malformed.header.address_family = AddressFamily::Inet;
        malformed.header.kind = RouteType::Unicast;
        malformed.header.table = 254;
        malformed.header.destination_prefix_length = 24;
        malformed.attributes = vec![RouteAttribute::Oif(2)];
        assert!(parse_netlink_route_message(&malformed, names).is_empty());

        let mut v4_default = RouteMessage::default();
        v4_default.header.address_family = AddressFamily::Inet;
        v4_default.header.kind = RouteType::Unicast;
        v4_default.header.table = 100;
        v4_default.header.destination_prefix_length = 0;
        v4_default.attributes = vec![
            RouteAttribute::Gateway(RouteAddress::Inet(Ipv4Addr::new(203, 0, 113, 1))),
            RouteAttribute::Oif(2),
        ];

        let routes = collect_netlink_routes(
            |family| match family {
                AddressFamily::Inet => Ok(vec![v4_default.clone()]),
                AddressFamily::Inet6 => Err("EAFNOSUPPORT".to_owned()),
                _ => Ok(Vec::new()),
            },
            names,
        )
        .expect("ipv4 routes survive ipv6.disable=1");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].interface, "eth0");
        assert_eq!(routes[0].destination.to_string(), "0.0.0.0/0");

        let both_failed = collect_netlink_routes(|_| Err("netlink unavailable".to_owned()), names);
        assert!(both_failed.is_err());
    }

    #[test]
    fn flow_offloading_disabled_honors_explicit_platform_overrides() {
        let disabled = PlatformConfig {
            flow_offloading: Some(false),
            flow_offloading_hw: Some(false),
            nat: crate::config::NatOverride::Auto,
        };
        assert!(flow_offloading_disabled(&disabled));

        let hw_enabled = PlatformConfig {
            flow_offloading: Some(false),
            flow_offloading_hw: Some(true),
            nat: crate::config::NatOverride::Auto,
        };
        assert!(!flow_offloading_disabled(&hw_enabled));
    }

    #[test]
    fn vpn_split_default_routes_are_not_classified_as_internal_tunnel_segments() {
        let config = AgentConfig {
            interface: "br-lan".to_owned(),
            interfaces: vec!["br-lan".to_owned()],
            ..AgentConfig::default()
        };
        let snapshot = TopologySnapshot {
            mode: TopologyMode::Router,
            ipv4_forwarding: true,
            ipv4_default_route: true,
            ipv6_forwarding: true,
            ipv6_default_route: true,
            interfaces: vec![
                InterfaceInfo {
                    name: "br-lan".to_owned(),
                    addresses: vec![("192.168.1.1".parse().unwrap(), 24)],
                    is_bridge: true,
                    is_tunnel: false,
                },
                InterfaceInfo {
                    name: "tun0".to_owned(),
                    addresses: vec![("10.9.0.1".parse().unwrap(), 24)],
                    is_bridge: false,
                    is_tunnel: true,
                },
            ],
            routes: vec![
                RouteInfo {
                    destination: "0.0.0.0/0".parse().unwrap(),
                    gateway: Some("203.0.113.1".parse().unwrap()),
                    interface: "wan0".to_owned(),
                },
                RouteInfo {
                    destination: "0.0.0.0/1".parse().unwrap(),
                    gateway: None,
                    interface: "tun0".to_owned(),
                },
                RouteInfo {
                    destination: "128.0.0.0/1".parse().unwrap(),
                    gateway: None,
                    interface: "tun0".to_owned(),
                },
                RouteInfo {
                    destination: "::/1".parse().unwrap(),
                    gateway: None,
                    interface: "tun0".to_owned(),
                },
                RouteInfo {
                    destination: "8000::/1".parse().unwrap(),
                    gateway: None,
                    interface: "tun0".to_owned(),
                },
                RouteInfo {
                    destination: "10.9.0.0/24".parse().unwrap(),
                    gateway: None,
                    interface: "tun0".to_owned(),
                },
            ],
            ..TopologySnapshot::default()
        };
        let segments = infer_segments_with_openwrt(&config, &snapshot, None).unwrap();
        assert!(
            segments
                .iter()
                .all(|segment| segment.subnet.prefix_length > 1)
        );
        assert!(
            segments
                .iter()
                .any(|segment| segment.subnet.to_string() == "10.9.0.0/24"
                    && segment.role == SegmentRole::Tunnel)
        );
    }
}
