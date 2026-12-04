pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host == "unknown" || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !host.contains('.') || host.len() > 253 || host.split('.').any(str::is_empty) {
        return None;
    }
    psl::domain_str(&host).map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::normalize_domain;

    #[test]
    fn normalizes_etld_plus_one() {
        for (input, expected) in [
            ("www.example.com", Some("example.com")),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("EXAMPLE.COM.", Some("example.com")),
            ("1.2.3.4", None),
            ("localhost", None),
            ("unknown", None),
            ("", None),
            ("example.com..", Some("example.com")),
            ("a..example.com", None),
        ] {
            assert_eq!(normalize_domain(input).as_deref(), expected, "{input}");
        }
    }
}
