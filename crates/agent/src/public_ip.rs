//! Best-effort discovery of the gateway's public (WAN) address.
//!
//! The Controller geolocates this address to place the gateway on the
//! destinations map. Discovery is optional: a disabled endpoint, an offline
//! network, or a rejected response only leaves the address empty, and the map
//! reports the gateway location as unavailable instead of guessing.
//!
//! Echo endpoints receive the gateway WAN address by definition, so the refresh
//! is hourly and requests bypass any system proxy: a proxy exit address would
//! not identify this gateway.

use std::io::Read as _;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use netqmon_protocol::normalize_public_address;
use reqwest::blocking::Client;

/// Environment override for the public-address echo endpoints. Entries are
/// separated by commas or whitespace and tried in order. An empty value
/// disables discovery entirely. Plain HTTP is only accepted for loopback and
/// private hosts because a public plaintext response can be injected.
pub(crate) const ENDPOINT_ENV: &str = "NETQMON_PUBLIC_ADDRESS_URL";
const DEFAULT_ENDPOINTS: [&str; 4] = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
];
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(3_600);
const RETRY_INTERVAL: Duration = Duration::from_secs(60);
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(900);
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: u64 = 128;

/// Cached gateway public address shared with the telemetry loop.
pub(crate) struct PublicAddress {
    current: Arc<RwLock<String>>,
}

impl PublicAddress {
    /// Starts background discovery when it is not disabled by configuration.
    pub(crate) fn spawn(shutdown: Arc<AtomicBool>) -> Self {
        let current = Arc::new(RwLock::new(String::new()));
        let Some(endpoints) = endpoints_from_env() else {
            return Self { current };
        };
        let shared = Arc::clone(&current);
        let spawned = thread::Builder::new()
            .name("netqmon-public-address".to_owned())
            .spawn(move || refresh_loop(&endpoints, &shared, &shutdown));
        if let Err(error) = spawned {
            eprintln!("public address discovery could not start: {error}");
        }
        Self { current }
    }

    /// Returns the most recently discovered address, or an empty string.
    pub(crate) fn current(&self) -> String {
        self.current
            .read()
            .map(|value| value.clone())
            .unwrap_or_default()
    }
}

fn endpoints_from_env() -> Option<Vec<String>> {
    let Ok(value) = std::env::var(ENDPOINT_ENV) else {
        return Some(default_endpoints());
    };
    let endpoints = parse_endpoints(&value);
    if endpoints.is_empty() && !value.trim().is_empty() {
        eprintln!("{ENDPOINT_ENV} has no usable HTTP(S) URL; public address discovery is off");
    }
    (!endpoints.is_empty()).then_some(endpoints)
}

fn default_endpoints() -> Vec<String> {
    DEFAULT_ENDPOINTS
        .iter()
        .map(|endpoint| (*endpoint).to_owned())
        .collect()
}

fn parse_endpoints(value: &str) -> Vec<String> {
    value
        .split(|character: char| character == ',' || character.is_ascii_whitespace())
        .filter(|endpoint| !endpoint.is_empty())
        .filter(|endpoint| is_allowed_endpoint(endpoint))
        .map(str::to_owned)
        .collect()
}

fn is_allowed_endpoint(endpoint: &str) -> bool {
    let Ok(uri) = endpoint.parse::<http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    match uri.scheme_str() {
        Some("https") => true,
        Some("http") => is_local_host(host),
        _ => false,
    }
}

fn is_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => {
            address.is_loopback() || address.is_private() || address.is_link_local()
        }
        Ok(IpAddr::V6(address)) => address.is_loopback() || is_private_ipv6(address),
        Err(_) => false,
    }
}

fn is_private_ipv6(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    (segments[0] & 0xfe00) == 0xfc00 || (segments[0] & 0xffc0) == 0xfe80
}

fn refresh_loop(endpoints: &[String], current: &RwLock<String>, shutdown: &AtomicBool) {
    let client = match Client::builder()
        .connect_timeout(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("netqmon-agent/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            eprintln!("public address discovery is off: {error}");
            return;
        }
    };
    let mut next = Instant::now();
    let mut first_endpoint = 0;
    let mut retry = RETRY_INTERVAL;
    while !shutdown.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= next {
            let mut discovered = None;
            for offset in 0..endpoints.len() {
                let index = (first_endpoint + offset) % endpoints.len();
                if let Some(address) = fetch(&client, &endpoints[index]) {
                    discovered = Some((address, index));
                    break;
                }
            }
            if let Some((address, index)) = discovered {
                if let Ok(mut value) = current.write() {
                    *value = address;
                }
                first_endpoint = index;
                retry = RETRY_INTERVAL;
                next = now + REFRESH_INTERVAL;
            } else {
                // Start from the next endpoint so one failing provider does
                // not delay every later refresh, and back off while the
                // network is down.
                first_endpoint = (first_endpoint + 1) % endpoints.len();
                next = now + retry;
                retry = (retry * 2).min(MAX_RETRY_INTERVAL);
            }
        }
        let sleep = next
            .saturating_duration_since(Instant::now())
            .min(SHUTDOWN_POLL_INTERVAL);
        thread::sleep(sleep.max(Duration::from_millis(50)));
    }
}

fn fetch(client: &Client, endpoint: &str) -> Option<String> {
    let response = client.get(endpoint).send().ok()?;
    if !response.status().is_success() {
        return None;
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES)
    {
        return None;
    }
    let mut body = String::new();
    response
        .take(MAX_RESPONSE_BYTES)
        .read_to_string(&mut body)
        .ok()?;
    normalize_public_address(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ordered_endpoint_lists_and_skips_unsafe_or_invalid_entries() {
        assert_eq!(
            parse_endpoints(
                " https://a.example/ip, https://b.example/ip\nhttps://c.example http://127.0.0.1:8080/ip"
            ),
            vec![
                "https://a.example/ip".to_owned(),
                "https://b.example/ip".to_owned(),
                "https://c.example".to_owned(),
                "http://127.0.0.1:8080/ip".to_owned(),
            ]
        );
        assert_eq!(
            parse_endpoints("ftp://a.example/ip,not-a-url,http://8.8.8.8/ip, http://[::1]/ip"),
            vec!["http://[::1]/ip".to_owned()]
        );
        assert!(parse_endpoints("   ,  ").is_empty());
    }

    #[test]
    fn allows_plain_http_only_for_local_hosts() {
        assert!(is_allowed_endpoint("https://example.net/ip"));
        assert!(is_allowed_endpoint("http://localhost:8080/ip"));
        assert!(is_allowed_endpoint("http://10.0.0.2/ip"));
        assert!(is_allowed_endpoint("http://[fd00::1]/ip"));
        assert!(is_allowed_endpoint("http://192.168.1.1/ip"));
        assert!(!is_allowed_endpoint("http://example.net/ip"));
        assert!(!is_allowed_endpoint("http://8.8.8.8/ip"));
    }
}
