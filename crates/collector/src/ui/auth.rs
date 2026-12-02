use std::net::Ipv6Addr;

use axum::http::{HeaderMap, Uri, uri::Authority};

pub(crate) const SESSION_COOKIE: &str = "netqmon_session";
pub(crate) const CLEAR_SESSION_COOKIE: &str = "netqmon_session=; HttpOnly; SameSite=Lax; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Priority=High";

pub(crate) fn session_cookie(value: &str, expires: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/; Expires={expires}; Priority=High{}",
        if secure { "; Secure" } else { "" }
    )
}

pub(crate) fn same_origin(headers: &HeaderMap, uri: &Uri) -> bool {
    let Some(origin) = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    else {
        return false;
    };
    // Uri inserts a slash for absolute URIs with an empty path.
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let Some(origin_norm) = normalize_origin(scheme, authority) else {
        return false;
    };

    let Some(host) = first_header_token(headers, "x-forwarded-host")
        .or_else(|| first_header_token(headers, "host"))
        .or_else(|| uri.authority().map(Authority::as_str))
    else {
        return false;
    };
    let proto = first_header_token(headers, "x-forwarded-proto")
        .or_else(|| uri.scheme_str().filter(|s| !s.is_empty()))
        .unwrap_or("http");

    let Some(expected_norm) = normalize_origin(proto, host) else {
        return false;
    };
    origin_norm == expected_norm
}

fn first_header_token<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn normalize_origin(scheme: &str, raw_authority: &str) -> Option<String> {
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return None;
    }
    let (host, port) = split_authority(raw_authority)?;
    let host = host.to_ascii_lowercase();
    let port = port
        .filter(|&port| !((scheme == "http" && port == 80) || (scheme == "https" && port == 443)));
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn split_authority(raw: &str) -> Option<(&str, Option<u16>)> {
    if raw.contains(['/', '?', '#', '@']) || raw.contains(char::is_whitespace) {
        return None;
    }
    raw.parse::<Authority>().ok()?;
    if raw.starts_with('[') {
        let end_bracket = raw.find(']')?;
        raw[1..end_bracket].parse::<Ipv6Addr>().ok()?;
        let host = &raw[..=end_bracket];
        let rest = &raw[end_bracket + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest.strip_prefix(':')?;
            Some(parse_strict_port(port_str)?)
        };
        return Some((host, port));
    }
    if raw.contains('[') || raw.contains(']') {
        return None;
    }
    if let Some((host, port_str)) = raw.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        return Some((host, Some(parse_strict_port(port_str)?)));
    }
    Some((raw, None))
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port_str.parse::<u16>().ok()
}

pub(crate) fn request_uses_https(headers: &HeaderMap, uri: &Uri) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"))
        || uri
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req_uri(raw: &str) -> Uri {
        raw.parse().unwrap()
    }

    #[test]
    fn origins_and_https() {
        let mut h = HeaderMap::new();
        h.insert("origin", "https://example.test".parse().unwrap());
        h.insert("host", "example.test".parse().unwrap());
        h.insert("x-forwarded-proto", "HTTPS, http".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/x")));
        assert!(request_uses_https(&h, &req_uri("/x")));
        h.insert("origin", "https://evil.test".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/x")));
        h.remove("origin");
        assert!(!same_origin(&h, &req_uri("/x")));
    }

    #[test]
    fn same_origin_normalizes_ports_case_and_forwarded_headers() {
        let mut h = HeaderMap::new();
        h.insert("origin", "https://EXAMPLE.com:443".parse().unwrap());
        h.insert("host", "example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/auth/login")));

        let mut h = HeaderMap::new();
        h.insert("origin", "https://example.com".parse().unwrap());
        h.insert("host", "EXAMPLE.COM:443".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/auth/login")));

        let mut h = HeaderMap::new();
        h.insert("origin", "http://h:80".parse().unwrap());
        h.insert("host", "H".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/auth/login")));

        let mut h = HeaderMap::new();
        h.insert("origin", "http://[::1]:80".parse().unwrap());
        h.insert("host", "[::1]".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/auth/login")));

        let mut h = HeaderMap::new();
        h.insert("origin", "http://[::1]:8080".parse().unwrap());
        h.insert("host", "[::1]".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/api/auth/login")));

        let mut h = HeaderMap::new();
        h.insert("origin", "https://a".parse().unwrap());
        h.insert("host", "fallback.internal".parse().unwrap());
        h.insert("x-forwarded-proto", "https, http".parse().unwrap());
        h.insert("x-forwarded-host", "a,,b".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/policies")));

        let mut h = HeaderMap::new();
        h.insert("origin", "http://fallback.test".parse().unwrap());
        h.insert("host", "fallback.test".parse().unwrap());
        h.insert("x-forwarded-host", "   ".parse().unwrap());
        h.insert("x-forwarded-proto", "".parse().unwrap());
        assert!(same_origin(&h, &req_uri("/api/policies")));

        let mut h = HeaderMap::new();
        h.insert("origin", "http://example.com".parse().unwrap());
        h.insert("host", "example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/api/policies")));

        let mut h = HeaderMap::new();
        h.insert("origin", "https://example.com:8443".parse().unwrap());
        h.insert("host", "example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/api/policies")));

        let mut h = HeaderMap::new();
        h.insert("origin", "https://evil.com".parse().unwrap());
        h.insert("host", "example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/api/policies")));
    }

    #[test]
    fn same_origin_rejects_malformed_ports_userinfo_fragments_and_expected_hosts() {
        for bad_origin in [
            "https://example.com:bad",
            "https://example.com:65536",
            "https://example.com:",
            "https://example.com:+443",
            "https://u:p@example.com",
            "https://user:pass@EXAMPLE.COM:443",
            "https://example.com/",
            "https://example.com/path",
            "https://example.com?",
            "https://example.com/#x",
            "https://example.com#x",
            "https://[::1]:bad",
            "https://[::1]:65536",
            "https://[::1]extra",
            "https://[]:443",
        ] {
            let mut h = HeaderMap::new();
            h.insert("origin", bad_origin.parse().unwrap());
            h.insert("host", "example.com".parse().unwrap());
            h.insert("x-forwarded-proto", "https".parse().unwrap());
            assert!(
                !same_origin(&h, &req_uri("https://example.com/api/auth/login")),
                "bad origin must be rejected: {bad_origin}"
            );
        }

        for (origin, bad_host) in [
            ("https://example.com", "example.com:bad"),
            ("https://example.com", "example.com:65536"),
            ("https://example.com", "example.com:"),
            ("https://example.com", ":443"),
            ("https://example.com", "u:p@example.com"),
            ("https://example.com", "example.com/"),
            ("https://example.com", "example.com?"),
            ("https://example.com", "example.com#x"),
            ("https://example.com", "example .com"),
            ("https://[not-ip]", "[not-ip]"),
            ("https://[::1]", "[::1]:65536"),
            ("https://[::1]", "[::1]extra"),
        ] {
            let mut h = HeaderMap::new();
            h.insert("origin", origin.parse().unwrap());
            h.insert("host", bad_host.parse().unwrap());
            h.insert("x-forwarded-proto", "https".parse().unwrap());
            assert!(
                !same_origin(&h, &req_uri("/api/policies")),
                "bad expected host must be rejected: {bad_host}"
            );
        }
    }

    #[test]
    fn same_origin_rejects_forwarded_host_with_a_path() {
        let mut h = HeaderMap::new();
        h.insert("origin", "https://example.com".parse().unwrap());
        h.insert("host", "example.com".parse().unwrap());
        h.insert("x-forwarded-host", "example.com/".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(!same_origin(&h, &req_uri("/api/policies")));
    }

    #[test]
    fn cookie_attributes() {
        assert_eq!(
            session_cookie("abc", "Wed, 21 Oct 2030 07:28:00 GMT", true),
            "netqmon_session=abc; HttpOnly; SameSite=Lax; Path=/; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Priority=High; Secure"
        );
        assert!(CLEAR_SESSION_COOKIE.contains("Priority=High"));
    }
}
