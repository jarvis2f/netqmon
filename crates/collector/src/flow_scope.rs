//! Collector-side correction for special destination addresses.
//!
//! Older Agents classify a flow from a configured client to a multicast,
//! broadcast or link-local destination as an Internet upload because that
//! destination does not match any configured segment. The Collector cannot
//! change the wire contract, so it reclassifies those flows before
//! persistence. Bytes, packets, the original destination and all reported
//! evidence stay untouched.

use std::net::IpAddr;

use netqmon_protocol::v1::{Direction, FlowDelta, FlowScope};

/// Packet destination classification used by the Collector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DestinationClass {
    /// A normal unicast destination. The agent's reported scope is kept.
    Unicast,
    /// A group or link-local destination that cannot be Internet.
    Special,
}

/// Classify an IP address used as a packet destination.
///
/// IPv4 subnet broadcast is deliberately not inferred here: it needs the
/// segment mask, which the topology layer already handles. Only the
/// destination-independent special ranges are recognized.
pub(crate) fn classify_destination(address: IpAddr) -> DestinationClass {
    let special = match address {
        IpAddr::V4(address) => {
            address.is_multicast() || address.is_broadcast() || address.is_link_local()
        }
        IpAddr::V6(address) => address.is_multicast() || address.is_unicast_link_local(),
    };
    if special {
        DestinationClass::Special
    } else {
        DestinationClass::Unicast
    }
}

/// Map an Agent-reported Internet flow to a special destination onto
/// `FlowScope::Internal`.
///
/// The temporary mapping keeps the flow visible while avoiding the upload
/// alert and Internet totals. Non-Internet scopes and malformed addresses are
/// left unchanged. Flows whose wire direction is unspecified do not identify
/// a destination, so they also keep the reported scope.
pub(crate) fn normalize_special_destination_scope(flow: &mut FlowDelta) {
    if flow.scope != FlowScope::Internet as i32 {
        return;
    }
    let Some(destination) = destination_address(flow) else {
        return;
    };
    if classify_destination(destination) == DestinationClass::Special {
        flow.scope = FlowScope::Internal as i32;
    }
}

fn destination_address(flow: &FlowDelta) -> Option<IpAddr> {
    match Direction::try_from(flow.direction).ok()? {
        Direction::Upload => parse_ip(&flow.remote_ip),
        Direction::Download => parse_ip(&flow.client_ip),
        Direction::Unspecified => None,
    }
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

    #[test]
    fn classifies_group_broadcast_and_link_local_destinations_as_special() {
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
                classify_destination(address.parse().unwrap()),
                DestinationClass::Special,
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
                classify_destination(address.parse().unwrap()),
                DestinationClass::Unicast,
                "{address}"
            );
        }
    }

    #[test]
    fn only_internet_upload_flows_with_a_special_destination_are_mapped() {
        let mut multicast = flow("192.0.2.10", "224.0.0.251", Direction::Upload);
        normalize_special_destination_scope(&mut multicast);
        assert_eq!(multicast.scope, FlowScope::Internal as i32);
        assert_eq!(multicast.remote_ip, vec![224, 0, 0, 251]);

        let mut unicast = flow("192.0.2.10", "1.1.1.1", Direction::Upload);
        normalize_special_destination_scope(&mut unicast);
        assert_eq!(unicast.scope, FlowScope::Internet as i32);

        let mut internal = flow("192.0.2.10", "224.0.0.251", Direction::Upload);
        internal.scope = FlowScope::Internal as i32;
        normalize_special_destination_scope(&mut internal);
        assert_eq!(internal.scope, FlowScope::Internal as i32);

        let mut unspecified = flow("192.0.2.10", "224.0.0.251", Direction::Unspecified);
        normalize_special_destination_scope(&mut unspecified);
        assert_eq!(unspecified.scope, FlowScope::Internet as i32);

        // The remote endpoint is the source of a download, not its destination.
        let mut download = flow("192.0.2.10", "224.0.0.251", Direction::Download);
        normalize_special_destination_scope(&mut download);
        assert_eq!(download.scope, FlowScope::Internet as i32);
    }

    fn flow(client: &str, remote: &str, direction: Direction) -> FlowDelta {
        FlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: client
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets()
                .to_vec(),
            remote_ip: remote
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .octets()
                .to_vec(),
            direction: direction as i32,
            scope: FlowScope::Internet as i32,
            ..FlowDelta::default()
        }
    }
}
