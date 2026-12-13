//! Collector-side correction for special flow endpoints.
//!
//! Older Agents classify a flow involving a multicast, broadcast or link-local
//! endpoint as Internet because that address does not match any configured
//! segment. This happens for outgoing uploads and for incoming packets whose
//! source is a group or link-local address. The Collector cannot change the
//! wire contract, so it reclassifies those flows before persistence. Bytes,
//! packets, both original endpoints and all reported evidence stay untouched.

use std::net::IpAddr;

use netqmon_protocol::v1::{FlowDelta, FlowScope};

/// Endpoint classification used by the Collector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EndpointClass {
    /// A normal unicast endpoint. The agent's reported scope is kept.
    Unicast,
    /// A group or link-local endpoint that cannot be Internet.
    Special,
}

/// Classify an IP address used as a flow endpoint.
///
/// IPv4 subnet broadcast is deliberately not inferred here: it needs the
/// segment mask, which the topology layer already handles. Only the
/// destination-independent special ranges are recognized.
pub(crate) fn classify_endpoint(address: IpAddr) -> EndpointClass {
    let special = match address {
        IpAddr::V4(address) => {
            address.is_multicast() || address.is_broadcast() || address.is_link_local()
        }
        IpAddr::V6(address) => address.is_multicast() || address.is_unicast_link_local(),
    };
    if special {
        EndpointClass::Special
    } else {
        EndpointClass::Unicast
    }
}

/// Map an Agent-reported Internet flow with either special endpoint onto
/// `FlowScope::Internal`.
///
/// The temporary mapping keeps the flow visible while avoiding the upload
/// alert and Internet totals. A special client (for example a link-local
/// address talking to a public server) is treated the same as a special remote
/// endpoint. Non-Internet scopes and malformed addresses are left unchanged.
pub(crate) fn normalize_special_endpoint_scope(flow: &mut FlowDelta) {
    if flow.scope != FlowScope::Internet as i32 {
        return;
    }
    if special_endpoint(&flow.client_ip) || special_endpoint(&flow.remote_ip) {
        flow.scope = FlowScope::Internal as i32;
    }
}

fn special_endpoint(bytes: &[u8]) -> bool {
    parse_ip(bytes).is_some_and(|address| classify_endpoint(address) == EndpointClass::Special)
}

fn parse_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes {
        [a, b, c, d] => Some(IpAddr::from([*a, *b, *c, *d])),
        bytes if bytes.len() == 16 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::from(octets))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netqmon_protocol::v1::Direction;

    #[test]
    fn classifies_group_broadcast_and_link_local_endpoints_as_special() {
        for address in [
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.10.1",
            "ff02::fb",
            "ff00::1",
            "fe80::1",
        ] {
            assert_eq!(
                classify_endpoint(address.parse().unwrap()),
                EndpointClass::Special,
                "{address}"
            );
        }
    }

    #[test]
    fn leaves_public_and_unconfigured_unicast_unchanged() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "192.0.2.10",
            "198.51.100.255",
            "2001:4860:4860::8888",
            "fd00::10",
        ] {
            assert_eq!(
                classify_endpoint(address.parse().unwrap()),
                EndpointClass::Unicast,
                "{address}"
            );
        }
    }

    #[test]
    fn maps_a_special_endpoint_in_either_direction() {
        for address in [
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.10.1",
            "ff02::fb",
            "ff00::1",
            "fe80::1",
        ] {
            let (unicast_client, public_remote) = if address.contains(':') {
                ("fd00::10", "2001:4860:4860::8888")
            } else {
                ("192.0.2.10", "1.1.1.1")
            };
            // The special address is the remote endpoint, as in an outgoing
            // multicast upload or an incoming multicast/link-local download.
            for direction in [Direction::Upload, Direction::Download] {
                let mut remote_special = flow(unicast_client, address, direction);
                normalize_special_endpoint_scope(&mut remote_special);
                assert_eq!(
                    remote_special.scope,
                    FlowScope::Internal as i32,
                    "remote {address} as {direction:?}"
                );
                assert_eq!(
                    remote_special.remote_ip,
                    ip_bytes(address),
                    "remote endpoint must be preserved"
                );
            }

            // The special address is the client endpoint, as in a link-local
            // client talking to a public server.
            for direction in [Direction::Upload, Direction::Download] {
                let mut client_special = flow(address, public_remote, direction);
                normalize_special_endpoint_scope(&mut client_special);
                assert_eq!(
                    client_special.scope,
                    FlowScope::Internal as i32,
                    "client {address} as {direction:?}"
                );
                assert_eq!(
                    client_special.client_ip,
                    ip_bytes(address),
                    "client endpoint must be preserved"
                );
            }
        }
    }

    #[test]
    fn maps_link_local_ipv6_client_toward_a_public_server() {
        let mut flow = flow("fe80::20", "2001:4860:4860::8888", Direction::Upload);
        normalize_special_endpoint_scope(&mut flow);
        assert_eq!(flow.scope, FlowScope::Internal as i32);
        assert_eq!(flow.client_ip, ip_bytes("fe80::20"));
        assert_eq!(flow.remote_ip, ip_bytes("2001:4860:4860::8888"));

        let mut ipv4 = flow_v4("169.254.20.1", "1.1.1.1");
        normalize_special_endpoint_scope(&mut ipv4);
        assert_eq!(ipv4.scope, FlowScope::Internal as i32);
    }

    #[test]
    fn leaves_normal_unicast_and_non_internet_scopes_unchanged() {
        for direction in [Direction::Upload, Direction::Download] {
            let mut unicast = flow("192.0.2.10", "1.1.1.1", direction);
            normalize_special_endpoint_scope(&mut unicast);
            assert_eq!(unicast.scope, FlowScope::Internet as i32);
        }

        let mut tunnel = flow("192.0.2.10", "224.0.0.251", Direction::Upload);
        tunnel.scope = FlowScope::Tunnel as i32;
        normalize_special_endpoint_scope(&mut tunnel);
        assert_eq!(tunnel.scope, FlowScope::Tunnel as i32);

        let mut malformed = flow("192.0.2.10", "1.1.1.1", Direction::Upload);
        malformed.remote_ip = vec![224, 0, 0];
        normalize_special_endpoint_scope(&mut malformed);
        assert_eq!(malformed.scope, FlowScope::Internet as i32);
    }

    fn flow(client: &str, remote: &str, direction: Direction) -> FlowDelta {
        let client: std::net::IpAddr = client.parse().unwrap();
        let remote: std::net::IpAddr = remote.parse().unwrap();
        FlowDelta {
            ip_version: if client.is_ipv4() { 4 } else { 6 },
            protocol: 17,
            client_ip: ip_bytes(&client.to_string()),
            remote_ip: ip_bytes(&remote.to_string()),
            direction: direction as i32,
            scope: FlowScope::Internet as i32,
            ..FlowDelta::default()
        }
    }

    fn flow_v4(client: &str, remote: &str) -> FlowDelta {
        let mut flow = flow(client, remote, Direction::Upload);
        flow.ip_version = 4;
        flow
    }

    fn ip_bytes(address: &str) -> Vec<u8> {
        match address.parse::<std::net::IpAddr>().unwrap() {
            std::net::IpAddr::V4(address) => address.octets().to_vec(),
            std::net::IpAddr::V6(address) => address.octets().to_vec(),
        }
    }
}
