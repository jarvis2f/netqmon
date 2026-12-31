use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use crate::config::{AgentConfig, DhcpLeaseFormat};
use crate::identity::{MacAddress, MacAddressParseError};
use crate::platform::PlatformKind;

pub(super) const DEFAULT_LEASE_PATH: &str = "/tmp/dhcp.leases";

const LINUX_DEFAULT_LEASE_CANDIDATES: &[&str] = &[
    "/var/lib/misc/dnsmasq.leases",
    "/var/lib/dhcp/dhcpd.leases",
    "/var/lib/kea/kea-leases4.csv",
    DEFAULT_LEASE_PATH,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DhcpLease {
    pub(super) expiry_unix_seconds: u64,
    pub(super) mac: MacAddress,
    pub(super) ip: IpAddr,
    pub(super) hostname: Option<String>,
    pub(super) client_identifier: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DhcpMetadata {
    pub(super) parameter_request_list: Vec<u8>,
    pub(super) vendor_class: Option<String>,
    pub(super) client_identifier: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DhcpObservation {
    pub(super) mac: MacAddress,
    pub(super) ip: Option<IpAddr>,
    pub(super) hostname: Option<String>,
    pub(super) metadata: DhcpMetadata,
}

impl DhcpObservation {
    pub(super) fn device_address(
        &self,
        topology: &crate::topology::TopologyContext,
    ) -> Option<IpAddr> {
        // A Discover without an IP can arrive from either side of a shared bridge.
        self.ip
            .filter(|address| !topology.is_excluded_device_address(*address))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DhcpLeaseSource {
    File {
        path: PathBuf,
        format: DhcpLeaseFormat,
        configured: bool,
    },
    PassiveOnly,
}

pub(crate) fn discover_lease_source(
    config: &AgentConfig,
    platform: PlatformKind,
) -> DhcpLeaseSource {
    if let Some(path) = &config.dhcp_lease_path {
        return DhcpLeaseSource::File {
            path: path.clone(),
            format: config.dhcp_lease_format,
            configured: true,
        };
    }
    let candidates: &[&str] = match platform {
        PlatformKind::OpenWrt => &[DEFAULT_LEASE_PATH],
        PlatformKind::GenericLinux => LINUX_DEFAULT_LEASE_CANDIDATES,
    };
    for candidate in candidates {
        let path = Path::new(candidate);
        if path.exists() {
            return DhcpLeaseSource::File {
                path: path.to_path_buf(),
                format: config.dhcp_lease_format,
                configured: false,
            };
        }
    }
    DhcpLeaseSource::PassiveOnly
}

pub(super) fn read_leases_with_format(
    path: &Path,
    format: DhcpLeaseFormat,
) -> Result<Vec<DhcpLease>, DhcpLeaseReadError> {
    if path.is_dir() {
        let mut entries = fs::read_dir(path)
            .map_err(DhcpLeaseReadError::Io)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(DhcpLeaseReadError::Io)?;
        entries.sort_by_key(|entry| entry.file_name());
        let mut by_ip = BTreeMap::new();
        for entry in entries {
            let entry_path = entry.path();
            if !entry_path.is_file() {
                continue;
            }
            let contents = fs::read_to_string(&entry_path).map_err(DhcpLeaseReadError::Io)?;
            let parsed = parse_leases_with_format(&contents, format, Some(&entry_path))
                .map_err(DhcpLeaseReadError::Parse)?;
            for lease in parsed {
                by_ip.insert(lease.ip, lease);
            }
        }
        return Ok(by_ip.into_values().collect());
    }
    let contents = fs::read_to_string(path).map_err(DhcpLeaseReadError::Io)?;
    parse_leases_with_format(&contents, format, Some(path)).map_err(DhcpLeaseReadError::Parse)
}

#[cfg(all(target_os = "linux", test))]
pub(super) fn read_leases(path: &Path) -> Result<Vec<DhcpLease>, DhcpLeaseReadError> {
    read_leases_with_format(path, DhcpLeaseFormat::Auto)
}

pub(super) fn parse_leases_with_format(
    contents: &str,
    format: DhcpLeaseFormat,
    path_hint: Option<&Path>,
) -> Result<Vec<DhcpLease>, DhcpLeaseParseError> {
    let resolved = match format {
        DhcpLeaseFormat::Auto => detect_lease_format(contents, path_hint),
        explicit => explicit,
    };
    match resolved {
        DhcpLeaseFormat::Dnsmasq | DhcpLeaseFormat::Auto => parse_leases(contents),
        DhcpLeaseFormat::Isc => parse_isc_leases(contents),
        DhcpLeaseFormat::Kea => parse_kea_leases(contents),
        DhcpLeaseFormat::SystemdNetworkd => parse_systemd_networkd_leases(contents),
    }
}

fn detect_lease_format(contents: &str, path_hint: Option<&Path>) -> DhcpLeaseFormat {
    if let Some(name) = path_hint
        .and_then(|path| path.file_name())
        .and_then(|name| name.to_str())
    {
        let lower = name.to_ascii_lowercase();
        if lower.contains("kea") || lower.ends_with(".csv") {
            return DhcpLeaseFormat::Kea;
        }
        if lower.contains("dhcpd.leases") {
            return DhcpLeaseFormat::Isc;
        }
    }
    for line in contents.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("lease ") && line.contains('{') {
            return DhcpLeaseFormat::Isc;
        }
        if line.starts_with("address,hwaddr,") {
            return DhcpLeaseFormat::Kea;
        }
        if line.starts_with("ADDRESS=") || line.starts_with("CLIENTID=") {
            return DhcpLeaseFormat::SystemdNetworkd;
        }
        break;
    }
    DhcpLeaseFormat::Dnsmasq
}

fn parse_isc_leases(contents: &str) -> Result<Vec<DhcpLease>, DhcpLeaseParseError> {
    let mut by_ip: BTreeMap<IpAddr, DhcpLease> = BTreeMap::new();
    let mut current_ip: Option<IpAddr> = None;
    let mut current_mac: Option<MacAddress> = None;
    let mut current_hostname: Option<String> = None;
    let mut current_active = true;
    let mut brace_depth: usize = 0;

    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if brace_depth == 0 {
            if let Some(rest) = line.strip_prefix("lease ") {
                let ip_str = rest.split_whitespace().next().unwrap_or("");
                let ip = ip_str
                    .parse::<IpAddr>()
                    .map_err(|_| DhcpLeaseParseError::Ip {
                        line: line_number,
                        value: ip_str.to_owned(),
                    })?;
                current_ip = Some(ip);
                current_mac = None;
                current_hostname = None;
                current_active = true;
                let opens = line.matches('{').count();
                let closes = line.matches('}').count();
                brace_depth = opens.saturating_sub(closes);
                if brace_depth == 0 && opens == 0 {
                    // Opening brace may be on the next line; wait for it only if `{` was absent.
                    brace_depth = 1;
                }
            }
            continue;
        }

        let opens = line.matches('{').count();
        let closes = line.matches('}').count();

        if brace_depth == 1 && opens == 0 && closes == 0 {
            let stmt = line.trim_end_matches(';').trim();
            if let Some(rest) = stmt.strip_prefix("hardware ethernet ") {
                let mac_str = rest.trim();
                let mac =
                    mac_str
                        .parse::<MacAddress>()
                        .map_err(|source| DhcpLeaseParseError::Mac {
                            line: line_number,
                            source,
                        })?;
                current_mac = Some(mac);
            } else if let Some(rest) = stmt.strip_prefix("client-hostname ") {
                let host = rest.trim().trim_matches('"').trim();
                if !host.is_empty() {
                    current_hostname = Some(host.to_owned());
                }
            } else if let Some(rest) = stmt.strip_prefix("binding state ") {
                current_active = rest.trim().eq_ignore_ascii_case("active");
            }
        }

        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        if brace_depth == 0 {
            if let Some(ip) = current_ip.take() {
                if current_active {
                    if let Some(mac) = current_mac.take() {
                        by_ip.insert(
                            ip,
                            DhcpLease {
                                expiry_unix_seconds: 0,
                                mac,
                                ip,
                                hostname: current_hostname.take(),
                                client_identifier: None,
                            },
                        );
                    }
                } else {
                    by_ip.remove(&ip);
                }
            }
            current_mac = None;
            current_hostname = None;
            current_active = true;
        }
    }
    Ok(by_ip.into_values().collect())
}

fn parse_kea_leases(contents: &str) -> Result<Vec<DhcpLease>, DhcpLeaseParseError> {
    let mut by_ip: BTreeMap<IpAddr, DhcpLease> = BTreeMap::new();
    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("address,hwaddr") {
            continue;
        }
        let fields = line.split(',').collect::<Vec<_>>();
        if fields.len() < 5 {
            return Err(DhcpLeaseParseError::FieldCount {
                line: line_number,
                count: fields.len(),
            });
        }
        let ip = fields[0]
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| DhcpLeaseParseError::Ip {
                line: line_number,
                value: fields[0].trim().to_owned(),
            })?;
        // Kea append-only CSV: valid_lifetime == 0 or state != 0 withdraws any prior active lease.
        let valid_lifetime = fields[3].trim();
        let state = fields.get(9).map(|value| value.trim()).unwrap_or("");
        if valid_lifetime == "0" || (!state.is_empty() && state != "0") {
            by_ip.remove(&ip);
            continue;
        }
        let mac =
            fields[1]
                .trim()
                .parse::<MacAddress>()
                .map_err(|source| DhcpLeaseParseError::Mac {
                    line: line_number,
                    source,
                })?;
        let expiry_unix_seconds =
            fields[4]
                .trim()
                .parse::<u64>()
                .map_err(|_| DhcpLeaseParseError::Expiry {
                    line: line_number,
                    value: fields[4].trim().to_owned(),
                })?;
        let client_identifier =
            (!fields[2].trim().is_empty()).then(|| parse_client_identifier(fields[2].trim()));
        let hostname = fields
            .get(8)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty() && *value != "*")
            .map(str::to_owned);
        by_ip.insert(
            ip,
            DhcpLease {
                expiry_unix_seconds,
                mac,
                ip,
                hostname,
                client_identifier,
            },
        );
    }
    Ok(by_ip.into_values().collect())
}

fn parse_systemd_networkd_leases(contents: &str) -> Result<Vec<DhcpLease>, DhcpLeaseParseError> {
    let mut ip: Option<IpAddr> = None;
    let mut mac: Option<MacAddress> = None;
    let mut hostname: Option<String> = None;
    let mut client_id: Option<Vec<u8>> = None;

    for (index, raw_line) in contents.lines().enumerate() {
        let line_number = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "ADDRESS" => {
                ip = Some(
                    value
                        .parse::<IpAddr>()
                        .map_err(|_| DhcpLeaseParseError::Ip {
                            line: line_number,
                            value: value.to_owned(),
                        })?,
                );
            }
            "HOSTNAME" if !value.is_empty() => hostname = Some(value.to_owned()),
            "CLIENTID" if !value.is_empty() => {
                let bytes = parse_client_identifier(value);
                if bytes.len() == 7 && bytes[0] == 1 {
                    mac = MacAddress::from_bytes(&bytes[1..7]).ok();
                } else if bytes.len() == 6 {
                    mac = MacAddress::from_bytes(&bytes).ok();
                }
                client_id = Some(bytes);
            }
            _ => {}
        }
    }

    match (ip, mac) {
        (Some(ip), Some(mac)) => Ok(vec![DhcpLease {
            expiry_unix_seconds: 0,
            mac,
            ip,
            hostname,
            client_identifier: client_id,
        }]),
        _ => Ok(Vec::new()),
    }
}

pub(super) fn parse_leases(contents: &str) -> Result<Vec<DhcpLease>, DhcpLeaseParseError> {
    contents
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| parse_lease(line, index + 1))
        .collect()
}

fn parse_lease(line: &str, line_number: usize) -> Result<DhcpLease, DhcpLeaseParseError> {
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() < 4 {
        return Err(DhcpLeaseParseError::FieldCount {
            line: line_number,
            count: fields.len(),
        });
    }
    let expiry_unix_seconds = fields[0].parse().map_err(|_| DhcpLeaseParseError::Expiry {
        line: line_number,
        value: fields[0].to_owned(),
    })?;
    let mac = fields[1]
        .parse()
        .map_err(|source| DhcpLeaseParseError::Mac {
            line: line_number,
            source,
        })?;
    let ip = fields[2].parse().map_err(|_| DhcpLeaseParseError::Ip {
        line: line_number,
        value: fields[2].to_owned(),
    })?;
    let hostname = (fields[3] != "*").then(|| fields[3].to_owned());
    let client_identifier = fields
        .get(4)
        .and_then(|value| (value != &"*").then(|| parse_client_identifier(value)));
    Ok(DhcpLease {
        expiry_unix_seconds,
        mac,
        ip,
        hostname,
        client_identifier,
    })
}

pub(super) fn parse_packet(payload: &[u8]) -> Result<DhcpObservation, DhcpPacketParseError> {
    if payload.len() < 240 {
        return Err(DhcpPacketParseError::Truncated);
    }
    let hlen = usize::from(payload[2]);
    if hlen != 6 {
        return Err(DhcpPacketParseError::UnsupportedHardwareLength(hlen));
    }
    let mac = MacAddress::from_bytes(&payload[28..34]).map_err(DhcpPacketParseError::InvalidMac)?;
    if payload[236..240] != [99, 130, 83, 99] {
        return Err(DhcpPacketParseError::MissingMagicCookie);
    }

    let mut hostname = None;
    let mut requested_ip = None;
    let mut discover = false;
    let mut parameter_request_list = Vec::new();
    let mut vendor_class = None;
    let mut client_identifier = Vec::new();
    let mut index = 240;
    while index < payload.len() {
        let option = payload[index];
        index += 1;
        if option == 0 {
            continue;
        }
        if option == 255 {
            break;
        }
        if index >= payload.len() {
            break;
        }
        let length = usize::from(payload[index]);
        index += 1;
        if index.saturating_add(length) > payload.len() {
            break;
        }
        let value = &payload[index..index + length];
        match option {
            12 => hostname = ascii_option(value),
            50 if value.len() == 4 => {
                requested_ip = Some(IpAddr::V4(Ipv4Addr::new(
                    value[0], value[1], value[2], value[3],
                )));
            }
            53 if value == [1] => discover = true,
            55 => parameter_request_list = value.to_vec(),
            60 => vendor_class = ascii_option(value),
            61 => client_identifier = value.to_vec(),
            _ => {}
        }
        index += length;
    }

    let ip = if discover {
        None
    } else {
        ipv4_at(payload, 16)
            .or_else(|| ipv4_at(payload, 12))
            .or(requested_ip)
    };
    Ok(DhcpObservation {
        mac,
        ip,
        hostname,
        metadata: DhcpMetadata {
            parameter_request_list,
            vendor_class,
            client_identifier,
        },
    })
}

fn ipv4_at(payload: &[u8], offset: usize) -> Option<IpAddr> {
    let bytes: [u8; 4] = payload.get(offset..offset + 4)?.try_into().ok()?;
    (bytes != [0, 0, 0, 0]).then(|| IpAddr::V4(Ipv4Addr::from(bytes)))
}

fn ascii_option(value: &[u8]) -> Option<String> {
    std::str::from_utf8(value)
        .ok()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn parse_client_identifier(value: &str) -> Vec<u8> {
    if value.contains(':') {
        let bytes = value
            .split(':')
            .map(|part| u8::from_str_radix(part, 16).ok())
            .collect::<Option<Vec<_>>>();
        if let Some(bytes) = bytes {
            return bytes;
        }
    }
    value.as_bytes().to_vec()
}

#[derive(Debug)]
pub(super) enum DhcpLeaseReadError {
    Io(std::io::Error),
    Parse(DhcpLeaseParseError),
}

impl fmt::Display for DhcpLeaseReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "could not read DHCP leases: {error}"),
            Self::Parse(error) => error.fmt(formatter),
        }
    }
}

impl Error for DhcpLeaseReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Parse(error) => Some(error),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DhcpLeaseParseError {
    FieldCount {
        line: usize,
        count: usize,
    },
    Expiry {
        line: usize,
        value: String,
    },
    Mac {
        line: usize,
        source: MacAddressParseError,
    },
    Ip {
        line: usize,
        value: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DhcpPacketParseError {
    Truncated,
    UnsupportedHardwareLength(usize),
    MissingMagicCookie,
    InvalidMac(MacAddressParseError),
}

impl fmt::Display for DhcpPacketParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("DHCP packet is shorter than the BOOTP header"),
            Self::UnsupportedHardwareLength(length) => {
                write!(
                    formatter,
                    "DHCP packet has unsupported hardware length {length}"
                )
            }
            Self::MissingMagicCookie => formatter.write_str("DHCP packet is missing magic cookie"),
            Self::InvalidMac(error) => write!(formatter, "DHCP packet has invalid MAC: {error}"),
        }
    }
}

impl Error for DhcpPacketParseError {}

impl fmt::Display for DhcpLeaseParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldCount { line, count } => {
                write!(
                    formatter,
                    "DHCP lease line {line} has {count} fields, expected at least 4"
                )
            }
            Self::Expiry { line, value } => {
                write!(
                    formatter,
                    "DHCP lease line {line} has invalid expiry {value:?}"
                )
            }
            Self::Mac { line, source } => {
                write!(
                    formatter,
                    "DHCP lease line {line} has invalid MAC address: {source}"
                )
            }
            Self::Ip { line, value } => {
                write!(
                    formatter,
                    "DHCP lease line {line} has invalid IP address {value:?}"
                )
            }
        }
    }
}

impl Error for DhcpLeaseParseError {}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/dhcp.leases");

    #[test]
    fn parses_dnsmasq_ipv4_and_ipv6_fixture() {
        let leases = parse_leases(FIXTURE).expect("fixture should parse");

        assert_eq!(leases.len(), 3);
        assert_eq!(leases[0].expiry_unix_seconds, 4_102_444_800);
        assert_eq!(leases[0].mac.to_string(), "02:00:00:00:00:10");
        assert_eq!(leases[0].ip, "192.0.2.10".parse::<IpAddr>().unwrap());
        assert_eq!(leases[0].hostname.as_deref(), Some("laptop"));
        assert_eq!(leases[1].hostname, None);
        assert!(leases[2].ip.is_ipv6());
    }

    #[test]
    fn parses_dnsmasq_client_identifier_when_present() {
        let leases =
            parse_leases("4102444800 02:00:00:00:00:10 192.0.2.10 laptop 01:02:00:00:00:00:10")
                .expect("lease with client-id should parse");

        assert_eq!(
            leases[0].client_identifier.as_deref(),
            Some(&[1, 2, 0, 0, 0, 0, 0x10][..])
        );
    }

    #[test]
    fn parses_dhcp_options_from_a_packet_capture() {
        let mut packet = vec![0_u8; 300];
        packet[0] = 1;
        packet[1] = 1;
        packet[2] = 6;
        packet[16..20].copy_from_slice(&[192, 0, 2, 20]);
        packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 20]);
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
        packet[240..246].copy_from_slice(&[55, 4, 1, 3, 6, 252]);
        packet[246..255].copy_from_slice(&[60, 7, b'a', b'n', b'd', b'r', b'o', b'i', b'd']);
        packet[255..262].copy_from_slice(&[12, 5, b'p', b'h', b'o', b'n', b'e']);
        packet[262..270].copy_from_slice(&[61, 6, 1, 2, 0, 0, 0, 20]);
        packet[270] = 255;

        let observation = parse_packet(&packet).expect("DHCP packet should parse");

        assert_eq!(observation.mac.to_string(), "02:00:00:00:00:14");
        assert_eq!(observation.ip, Some("192.0.2.20".parse().unwrap()));
        assert_eq!(observation.hostname.as_deref(), Some("phone"));
        assert_eq!(
            observation.metadata.parameter_request_list,
            vec![1, 3, 6, 252]
        );
        assert_eq!(
            observation.metadata.vendor_class.as_deref(),
            Some("android")
        );
        assert_eq!(
            observation.metadata.client_identifier,
            vec![1, 2, 0, 0, 0, 20]
        );
    }

    #[test]
    fn shared_bridge_discover_does_not_admit_device_metadata() {
        use crate::topology::{NetworkSegment, SegmentRole, SegmentSource, TopologyContext};

        let mut topology = TopologyContext::default();
        topology
            .add_interface_address("192.168.3.1".parse().unwrap(), 24)
            .unwrap();
        topology.snapshot.segments.push(NetworkSegment {
            subnet: "192.168.216.0/24".parse().unwrap(),
            interface: None,
            role: SegmentRole::Wan,
            source: SegmentSource::KernelRoute,
            confidence: 85,
        });
        let mut packet = vec![0_u8; 240];
        packet[0] = 1;
        packet[2] = 6;
        packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 20]);
        packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
        packet.extend_from_slice(&[53, 1, 1, 12, 3, b't', b'v', b'1', 55, 2, 1, 6, 255]);

        let discover = parse_packet(&packet).unwrap();
        assert_eq!(discover.hostname.as_deref(), Some("tv1"));
        assert_eq!(discover.device_address(&topology), None);

        // A preferred IP carried by Discover still cannot identify the client.
        packet.pop();
        packet.extend_from_slice(&[50, 4, 192, 168, 3, 20, 255]);
        assert_eq!(
            parse_packet(&packet).unwrap().device_address(&topology),
            None
        );

        packet[242] = 3; // DHCPREQUEST with the requested LAN address.
        let request = parse_packet(&packet).unwrap();
        assert_eq!(
            request.device_address(&topology),
            Some("192.168.3.20".parse().unwrap())
        );
        assert_eq!(request.metadata.parameter_request_list, [1, 6]);

        let length = packet.len();
        packet[length - 3] = 216;
        assert_eq!(
            parse_packet(&packet).unwrap().device_address(&topology),
            None
        );
    }

    #[test]
    fn reports_the_malformed_fixture_line() {
        let error = parse_leases("not-a-time 02:00:00:00:00:10 192.0.2.10 laptop")
            .expect_err("invalid expiry should fail");

        assert!(matches!(error, DhcpLeaseParseError::Expiry { line: 1, .. }));
    }

    #[test]
    fn parses_isc_dhcpd_leases_and_skips_inactive_entries() {
        let isc = r#"
# ISC DHCP synthetic lease fixture
lease 192.0.2.30 {
  starts 4 2026/12/26 01:00:00;
  ends 4 2026/12/26 13:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:00:30;
  client-hostname "workstation";
}
lease 192.0.2.31 {
  binding state free;
  hardware ethernet 02:00:00:00:00:31;
  client-hostname "retired";
}
"#;
        let leases = parse_leases_with_format(isc, DhcpLeaseFormat::Auto, None).unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, "192.0.2.30".parse::<IpAddr>().unwrap());
        assert_eq!(leases[0].mac.to_string(), "02:00:00:00:00:30");
        assert_eq!(leases[0].hostname.as_deref(), Some("workstation"));
    }

    #[test]
    fn parses_kea_csv_leases_and_rejects_malformed_rows() {
        let kea = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.40,02:00:00:00:00:40,01:02:00:00:00:00:40,3600,4102444800,1,0,0,nas-box,0,,0
192.0.2.41,02:00:00:00:00:41,,3600,4102444800,1,0,0,expired-box,2,,0
";
        let leases = parse_leases_with_format(kea, DhcpLeaseFormat::Auto, None).unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, "192.0.2.40".parse::<IpAddr>().unwrap());
        assert_eq!(leases[0].mac.to_string(), "02:00:00:00:00:40");
        assert_eq!(leases[0].hostname.as_deref(), Some("nas-box"));
        assert_eq!(leases[0].expiry_unix_seconds, 4_102_444_800);

        let malformed = "address,hwaddr,client_id,valid_lifetime,expire\n192.0.2.40,bad-mac\n";
        let err = parse_leases_with_format(malformed, DhcpLeaseFormat::Kea, None).unwrap_err();
        assert!(matches!(
            err,
            DhcpLeaseParseError::FieldCount { line: 2, .. }
        ));
    }

    #[test]
    fn parses_systemd_networkd_lease_file() {
        let systemd =
            "ADDRESS=192.0.2.50\nHOSTNAME=gateway-client\nCLIENTID=01:02:00:00:00:00:50\n";
        let leases = parse_leases_with_format(systemd, DhcpLeaseFormat::Auto, None).unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, "192.0.2.50".parse::<IpAddr>().unwrap());
        assert_eq!(leases[0].mac.to_string(), "02:00:00:00:00:50");
        assert_eq!(leases[0].hostname.as_deref(), Some("gateway-client"));
    }

    #[test]
    fn isc_and_kea_append_only_logs_withdraw_released_leases_and_handle_nested_blocks() {
        let isc = r#"
lease 192.0.2.30 {
  binding state active;
  hardware ethernet 02:00:00:00:00:30;
  on commit {
    set clip = binary-to-ascii(10, 8, ".", leased-address);
  }
  client-hostname "old-host";
}
lease 192.0.2.30 {
  binding state free;
  hardware ethernet 02:00:00:00:00:30;
}
lease 192.0.2.32 {
  binding state active;
  on release {
    execute("/bin/true");
  }
  hardware ethernet 02:00:00:00:00:32;
  client-hostname "kept-host";
}
"#;
        let isc_leases = parse_leases_with_format(isc, DhcpLeaseFormat::Isc, None).unwrap();
        assert_eq!(isc_leases.len(), 1);
        assert_eq!(isc_leases[0].ip, "192.0.2.32".parse::<IpAddr>().unwrap());
        assert_eq!(isc_leases[0].hostname.as_deref(), Some("kept-host"));

        let kea = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.0.2.40,02:00:00:00:00:40,,3600,4102444800,1,0,0,nas-box,0,,0
192.0.2.40,02:00:00:00:00:40,,0,4102444800,1,0,0,nas-box,0,,0
192.0.2.41,02:00:00:00:00:41,,3600,4102444800,1,0,0,box-a,0,,0
192.0.2.41,02:00:00:00:00:41,,3600,4102444800,1,0,0,box-a,2,,0
192.0.2.42,02:00:00:00:00:42,,3600,4102444800,1,0,0,box-b,0,,0
";
        let kea_leases = parse_leases_with_format(kea, DhcpLeaseFormat::Kea, None).unwrap();
        assert_eq!(kea_leases.len(), 1);
        assert_eq!(kea_leases[0].ip, "192.0.2.42".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn read_leases_supports_systemd_networkd_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("2"),
            "ADDRESS=192.0.2.60\nHOSTNAME=netd-a\nCLIENTID=01:02:00:00:00:00:60\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("3"),
            "ADDRESS=192.0.2.61\nHOSTNAME=netd-b\nCLIENTID=01:02:00:00:00:00:61\n",
        )
        .unwrap();
        let leases = read_leases_with_format(dir.path(), DhcpLeaseFormat::SystemdNetworkd).unwrap();
        assert_eq!(leases.len(), 2);
        assert_eq!(leases[0].hostname.as_deref(), Some("netd-a"));
        assert_eq!(leases[1].hostname.as_deref(), Some("netd-b"));
    }
}
