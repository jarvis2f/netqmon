//! Canonical destination-domain handling shared by the collector write path
//! and the storage dictionary boundary.
//!
//! A domain is only a valid destination label when it is a DNS name, not a
//! transport address. Keeping one canonicalizer here means the collector and
//! the storage dictionary apply the same rules, so a value that survives the
//! collector can be interned as-is and a defensive storage guard never has to
//! rewrite a stored fact.

use std::net::{IpAddr, Ipv4Addr};

/// Maximum canonical DNS name length, matching the DNS wire-format limit.
pub const MAX_DOMAIN_LENGTH: usize = 253;

/// Maximum length of a single DNS label.
pub const MAX_LABEL_LENGTH: usize = 63;

/// Canonicalize a domain candidate for persistence.
///
/// Trims surrounding whitespace, lowercases ASCII letters, strips exactly one
/// trailing root dot and strips an HTTP `Host`-style `:port` suffix. Bracketed
/// IPv6 literals, IP addresses (including IPv4-mapped IPv6), empty values,
/// over-long values and structurally invalid names return `None`.
///
/// Valid single-label internal names and `_` service labels are preserved so
/// that names such as `localhost` and `_airplay._tcp.local` keep working.
#[must_use]
pub fn normalize_domain(raw: &str) -> Option<String> {
    let host = extract_host(raw)?;
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if host.is_empty()
        || host.len() > MAX_DOMAIN_LENGTH
        || is_ip_literal(&host)
        || !valid_name(&host)
    {
        return None;
    }
    Some(host)
}

/// Whether `value` is a legacy IP-literal destination that must not be shown as
/// a domain. This is a pure read-side predicate: it never rewrites or deletes
/// stored rows.
#[must_use]
pub fn is_ip_literal_domain(value: &str) -> bool {
    let host = host_without_port(value.trim());
    let host = host.trim_end_matches('.');
    !host.is_empty() && (host.parse::<IpAddr>().is_ok() || host.parse::<Ipv4Addr>().is_ok())
}

/// Extract the host part of a raw candidate, rejecting bracketed IPv6 literals
/// and malformed `Host:port` values.
fn extract_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if host.is_empty()
            || host.contains(':')
            || port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        return Some(host);
    }
    Some(trimmed)
}

/// Strip an optional `Host:port` suffix, including one after a bracketed
/// literal. Unbracketed IPv6 values are returned intact for literal detection.
fn host_without_port(value: &str) -> &str {
    if let Some(rest) = value.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    if let Some((host, port)) = value.rsplit_once(':')
        && !host.is_empty()
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return host;
    }
    value
}

fn is_ip_literal(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || host.parse::<Ipv4Addr>().is_ok()
}

fn valid_name(host: &str) -> bool {
    let mut labels = 0;
    for label in host.split('.') {
        labels += 1;
        if label.is_empty()
            || label.len() > MAX_LABEL_LENGTH
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return false;
        }
    }
    labels > 0
}

#[cfg(test)]
mod tests {
    use super::{is_ip_literal_domain, normalize_domain};

    #[test]
    fn canonicalizes_dns_names() {
        for (input, expected) in [
            ("example.com", Some("example.com")),
            ("  Example.COM  ", Some("example.com")),
            ("example.com.", Some("example.com")),
            ("example.com:443", Some("example.com")),
            ("Example.COM.:8443", Some("example.com")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            ("_airplay._tcp.local", Some("_airplay._tcp.local")),
            ("_http._tcp.example.com", Some("_http._tcp.example.com")),
            ("localhost", Some("localhost")),
            ("router", Some("router")),
            ("device.office.local", Some("device.office.local")),
            ("a-1.example", Some("a-1.example")),
        ] {
            assert_eq!(normalize_domain(input).as_deref(), expected, "{input}");
        }
    }

    #[test]
    fn rejects_addresses_and_malformed_names() {
        let long_label = "a".repeat(64);
        let long_name = format!("{long_label}.example");
        let over_long = "abcdefghij".repeat(26);
        for input in [
            "",
            "   ",
            ".",
            "..",
            "example..com",
            ".example.com",
            "example.com..",
            "1.2.3.4",
            "1.2.3.4:80",
            "192.0.2.1.",
            "::1",
            "[::1]",
            "[::1]:443",
            "2001:db8::1",
            "[2001:db8::1]:443",
            "::ffff:192.0.2.1",
            "[::ffff:192.0.2.1]",
            "example.com:",
            "example.com:https",
            "-bad.example",
            "bad-.example",
            "has space.example",
            "under/score.example",
            "münchen.example",
            long_label.as_str(),
            long_name.as_str(),
            over_long.as_str(),
        ] {
            assert_eq!(normalize_domain(input), None, "{input}");
        }
    }

    #[test]
    fn accepts_maximum_length_name() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "d".repeat(61));
        assert_eq!(name.len(), 253);
        assert_eq!(normalize_domain(&name), Some(name));
    }

    #[test]
    fn detects_legacy_ip_literal_domains() {
        for value in [
            "1.2.3.4",
            "1.2.3.4:443",
            "192.0.2.1.",
            "::1",
            "[::1]",
            "[::ffff:192.0.2.1]:8443",
        ] {
            assert!(is_ip_literal_domain(value), "{value}");
        }
        for value in [
            "example.com",
            "localhost",
            "_airplay._tcp.local",
            "",
            "1.2.3",
        ] {
            assert!(!is_ip_literal_domain(value), "{value}");
        }
    }
}
