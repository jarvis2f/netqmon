pub(crate) fn normalize_domain(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host == "unknown" || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if !host.contains('.')
        || host.len() > 253
        || host.split('.').any(str::is_empty)
        || host.ends_with(".arpa")
    {
        return None;
    }
    let domain = psl::domain(host.as_bytes())?;
    // The PSL fallback rule also matches unlisted suffixes such as .local and .lan.
    if !domain.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(domain.as_bytes())
        .ok()
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::normalize_domain;

    #[test]
    fn normalizes_etld_plus_one() {
        for (input, expected) in [
            ("www.example.com", Some("example.com")),
            ("a.b.example.co.uk", Some("example.co.uk")),
            ("local.example.com", Some("example.com")),
            ("a.project.github.io", Some("project.github.io")),
            ("EXAMPLE.COM.", Some("example.com")),
            ("1.2.3.4", None),
            ("localhost", None),
            ("unknown", None),
            ("", None),
            ("example.com..", Some("example.com")),
            ("a..example.com", None),
            (" NAS.Office.LOCAL. ", None),
            ("router.lan", None),
            ("api.service.internal", None),
            ("device.corp", None),
            ("dev.example.test", None),
            ("nas.home.arpa", None),
            ("1.0.0.127.in-addr.arpa", None),
        ] {
            assert_eq!(normalize_domain(input).as_deref(), expected, "{input}");
        }
    }
}
