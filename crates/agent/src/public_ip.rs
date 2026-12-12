//! Best-effort discovery of the gateway's public (WAN) address.
//!
//! The Controller geolocates this address to place the gateway on the
//! destinations map. Discovery is optional: a disabled endpoint, an offline
//! network, or a rejected response only leaves the address empty, and the map
//! reports the gateway location as unavailable instead of guessing.

use std::io::Read as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use reqwest::blocking::Client;

/// Environment override for the public-address echo endpoints. Entries are
/// separated by commas or whitespace and tried in order. An empty value
/// disables discovery entirely.
pub(crate) const ENDPOINT_ENV: &str = "NETQMON_PUBLIC_ADDRESS_URL";
const DEFAULT_ENDPOINTS: [&str; 4] = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
    "https://checkip.amazonaws.com",
];
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const REFRESH_INTERVAL: Duration = Duration::from_secs(900);
const RETRY_INTERVAL: Duration = Duration::from_secs(60);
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
        eprintln!("{ENDPOINT_ENV} has no absolute HTTP(S) URL; public address discovery is off");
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
        .filter(|endpoint| is_http_endpoint(endpoint))
        .map(str::to_owned)
        .collect()
}

fn is_http_endpoint(endpoint: &str) -> bool {
    endpoint.parse::<http::Uri>().is_ok_and(|uri| {
        matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some()
    })
}

fn refresh_loop(endpoints: &[String], current: &RwLock<String>, shutdown: &AtomicBool) {
    let client = match Client::builder()
        .connect_timeout(REQUEST_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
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
                    *value = address.to_string();
                }
                first_endpoint = index;
                next = now + REFRESH_INTERVAL;
            } else {
                // Start from the next endpoint so one failing provider does
                // not delay every later refresh.
                first_endpoint = (first_endpoint + 1) % endpoints.len();
                next = now + RETRY_INTERVAL;
            }
        }
        let sleep = next
            .saturating_duration_since(Instant::now())
            .min(SHUTDOWN_POLL_INTERVAL);
        thread::sleep(sleep.max(Duration::from_millis(50)));
    }
}

fn fetch(client: &Client, endpoint: &str) -> Option<IpAddr> {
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
    parse_public_address(&body)
}

fn parse_public_address(body: &str) -> Option<IpAddr> {
    let address = match body.trim().parse::<IpAddr>().ok()? {
        IpAddr::V6(value) => value.to_ipv4_mapped().map_or(IpAddr::V6(value), IpAddr::V4),
        address @ IpAddr::V4(_) => address,
    };
    is_public(address).then_some(address)
}

/// Rejects addresses that cannot identify the gateway on a public map.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(value) => {
            !(value.is_unspecified()
                || value.is_loopback()
                || value.is_private()
                || value.is_link_local()
                || value.is_broadcast()
                || value.is_documentation()
                || value.is_multicast())
        }
        IpAddr::V6(value) => {
            if value.is_unspecified() || value.is_loopback() || value.is_multicast() {
                return false;
            }
            if let Some(mapped) = value.to_ipv4_mapped() {
                return is_public(IpAddr::V4(mapped));
            }
            let segments = value.segments();
            // fc00::/7 unique local, fe80::/10 link local and 2001:db8::/32
            // documentation prefixes are not routable gateway addresses.
            (segments[0] & 0xfe00) != 0xfc00
                && (segments[0] & 0xffc0) != 0xfe80
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_public_addresses_and_rejects_private_or_malformed_values() {
        assert_eq!(
            parse_public_address(" 203.0.114.10\n"),
            Some("203.0.114.10".parse().unwrap())
        );
        assert_eq!(
            parse_public_address("2001:4860:4860::8888"),
            Some("2001:4860:4860::8888".parse().unwrap())
        );
        assert_eq!(parse_public_address("192.168.1.1"), None);
        assert_eq!(parse_public_address("10.0.0.1"), None);
        assert_eq!(parse_public_address("127.0.0.1"), None);
        assert_eq!(parse_public_address("fd00::1"), None);
        assert_eq!(parse_public_address("fe80::1"), None);
        assert_eq!(parse_public_address("2001:db8::1"), None);
        assert_eq!(parse_public_address("not-an-address"), None);
    }

    #[test]
    fn treats_ipv4_mapped_ipv6_through_its_ipv4_form() {
        assert_eq!(
            parse_public_address("::ffff:8.8.8.8"),
            Some("8.8.8.8".parse().unwrap())
        );
        assert_eq!(parse_public_address("::ffff:192.168.0.2"), None);
    }

    #[test]
    fn parses_ordered_endpoint_lists_and_skips_invalid_entries() {
        assert_eq!(
            parse_endpoints(" https://a.example/ip, https://b.example/ip\nhttps://c.example "),
            vec![
                "https://a.example/ip".to_owned(),
                "https://b.example/ip".to_owned(),
                "https://c.example".to_owned()
            ]
        );
        assert_eq!(
            parse_endpoints("ftp://a.example/ip,not-a-url, https://b.example"),
            vec!["https://b.example".to_owned()]
        );
        assert!(parse_endpoints("   ,  ").is_empty());
    }
}
