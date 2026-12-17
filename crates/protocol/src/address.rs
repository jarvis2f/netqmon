//! Canonical validation for agent-reported gateway WAN addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest textual form we accept, leaving room around a full IPv6 literal.
const MAX_TEXT_LEN: usize = 64;

/// Returns the canonical public address when `value` is a globally routable
/// unicast address, or `None` for private, reserved, malformed or overlong
/// input.
///
/// IPv4-mapped IPv6 and 6to4 addresses are reduced to the public IPv4 address
/// they embed so one gateway cannot appear under several textual forms.
#[must_use]
pub fn normalize_public_address(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > MAX_TEXT_LEN {
        return None;
    }
    match value.parse::<IpAddr>().ok()? {
        IpAddr::V4(address) => is_public_v4(address).then(|| address.to_string()),
        IpAddr::V6(address) => normalize_v6(address),
    }
}

fn normalize_v6(address: Ipv6Addr) -> Option<String> {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_v4(mapped).then(|| mapped.to_string());
    }
    let segments = address.segments();
    // 6to4 embeds the public IPv4 address in 2002:V4::/48. Report that address
    // so the location matches what GeoIP can resolve.
    if segments[0] == 0x2002 {
        let embedded = Ipv4Addr::from((u32::from(segments[1]) << 16) | u32::from(segments[2]));
        return is_public_v4(embedded).then(|| embedded.to_string());
    }
    is_public_v6(address).then(|| address.to_string())
}

/// Rejects the IANA special-purpose IPv4 ranges that cannot be a gateway WAN
/// address, besides the ranges with dedicated `Ipv4Addr` predicates.
fn is_public_v4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    !(address.is_unspecified()
        || address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || address.is_broadcast()
        || address.is_documentation()
        || address.is_multicast()
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 198 && matches!(octets[1], 18 | 19))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99))
}

/// Rejects addresses outside global unicast and the IANA special-purpose
/// blocks that still fall inside `2000::/3`.
fn is_public_v6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    if (segments[0] & 0xe000) != 0x2000 {
        return false;
    }
    let second = segments[1];
    if segments[0] == 0x2001 {
        // 2001::/32 Teredo, 2001:2::/48 benchmarking, 2001:10::/28 and
        // 2001:20::/28 ORCHID, 2001:30::/28 DRONA, 2001:db8::/32 documentation.
        if second == 0x0000
            || second == 0x0002
            || (second & 0xfff0) == 0x0010
            || (second & 0xfff0) == 0x0020
            || (second & 0xfff0) == 0x0030
            || second == 0x0db8
        {
            return false;
        }
    }
    // 3fff::/20 documentation.
    if segments[0] == 0x3fff && (second & 0xf000) == 0 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_global_unicast_and_returns_the_canonical_form() {
        assert_eq!(
            normalize_public_address(" 8.8.8.8\n").as_deref(),
            Some("8.8.8.8")
        );
        assert_eq!(
            normalize_public_address("2001:4860:4860:0000:0000:0000:0000:8888").as_deref(),
            Some("2001:4860:4860::8888")
        );
        assert_eq!(
            normalize_public_address("::ffff:8.8.8.8").as_deref(),
            Some("8.8.8.8")
        );
        assert_eq!(
            normalize_public_address("2002:0808:0808::1").as_deref(),
            Some("8.8.8.8")
        );
    }

    #[test]
    fn rejects_private_reserved_and_malformed_ipv4() {
        for value in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.10",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.24",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "not-an-address",
        ] {
            assert_eq!(normalize_public_address(value), None, "{value}");
        }
    }

    #[test]
    fn rejects_non_global_or_special_ipv6_and_embedded_private_addresses() {
        for value in [
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:30::1",
            "2001:db8::1",
            "3fff::1",
            "64:ff9b::8.8.8.8",
            "2002:0a00:0001::1",
            "::ffff:192.168.0.2",
        ] {
            assert_eq!(normalize_public_address(value), None, "{value}");
        }
    }

    #[test]
    fn rejects_overlong_text() {
        let value = "8".repeat(MAX_TEXT_LEN + 1);
        assert_eq!(normalize_public_address(&value), None);
    }
}
