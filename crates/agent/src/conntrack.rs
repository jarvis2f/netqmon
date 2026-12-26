use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use portable_atomic::AtomicU64;

use crate::flow::FlowKey;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct FlowTuple {
    pub protocol: u8,
    pub source: IpAddr,
    pub source_port: u16,
    pub destination: IpAddr,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConntrackEntry {
    pub original: FlowTuple,
    pub reply: FlowTuple,
    pub source_nat: bool,
    pub destination_nat: bool,
}

#[derive(Debug, Default)]
pub struct ConntrackStats {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub refreshes: AtomicU64,
    pub refresh_success: AtomicU64,
    pub refresh_failed: AtomicU64,
    pub entries: AtomicU64,
    pub refresh_duration_us: AtomicU64,
}

impl ConntrackStats {
    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_refresh(&self, success: bool, entries: usize, duration_us: u64) {
        self.refreshes.fetch_add(1, Ordering::Relaxed);
        if success {
            self.refresh_success.fetch_add(1, Ordering::Relaxed);
        } else {
            self.refresh_failed.fetch_add(1, Ordering::Relaxed);
        }
        self.entries.store(entries as u64, Ordering::Relaxed);
        self.refresh_duration_us
            .store(duration_us, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ConntrackStatsSnapshot {
        ConntrackStatsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            refreshes: self.refreshes.load(Ordering::Relaxed),
            refresh_success: self.refresh_success.load(Ordering::Relaxed),
            refresh_failed: self.refresh_failed.load(Ordering::Relaxed),
            entries: self.entries.load(Ordering::Relaxed),
            refresh_duration_us: self.refresh_duration_us.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ConntrackStatsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub refreshes: u64,
    pub refresh_success: u64,
    pub refresh_failed: u64,
    pub entries: u64,
    pub refresh_duration_us: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ConntrackContext {
    entries: Vec<ConntrackEntry>,
    observed: HashMap<FlowTuple, u32>,
}

/// Exact accepted TCP connections owned by local proxy listeners.
///
/// REDIRECT terminates the client's connection in the local proxy. On kernels
/// where the proxy socket is visible in `/proc/net/tcp{,6}` but the translated
/// reply tuple is not exposed through conntrack, this table supplies the
/// missing client-port -> local-proxy-port evidence without guessing.
#[derive(Clone, Debug, Default)]
pub struct ProxySocketContext {
    by_client: HashMap<(IpAddr, u16), (IpAddr, u16)>,
}

impl ProxySocketContext {
    pub fn discover() -> Self {
        let mut context = Self::default();
        for (path, ipv6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
            if let Ok(contents) = fs::read_to_string(path) {
                context.insert_contents(&contents, ipv6);
            }
        }
        context
    }

    #[cfg(test)]
    pub(crate) fn from_connections(
        connections: impl IntoIterator<Item = ((IpAddr, u16), (IpAddr, u16))>,
    ) -> Self {
        Self {
            by_client: connections.into_iter().collect(),
        }
    }

    pub fn lookup(&self, client: IpAddr, client_port: u16) -> Option<(IpAddr, u16)> {
        self.by_client.get(&(client, client_port)).copied()
    }

    fn insert_contents(&mut self, contents: &str, ipv6: bool) {
        let mut listener_ports = std::collections::HashSet::new();
        let mut accepted = Vec::new();
        for line in contents.lines().skip(1) {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() < 4 {
                continue;
            }
            let Some((local_ip, local_port)) = parse_proc_address(fields[1], ipv6) else {
                continue;
            };
            let state = fields[3];
            if state == "0A" {
                listener_ports.insert(local_port);
                continue;
            }
            if state != "01" {
                continue;
            }
            let Some((remote_ip, remote_port)) = parse_proc_address(fields[2], ipv6) else {
                continue;
            };
            accepted.push((local_ip, local_port, remote_ip, remote_port));
        }
        for (local_ip, local_port, remote_ip, remote_port) in accepted {
            if listener_ports.contains(&local_port) {
                self.by_client
                    .entry((remote_ip, remote_port))
                    .or_insert((local_ip, local_port));
            }
        }
    }
}

fn parse_proc_address(value: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (address, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if ipv6 {
        if address.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (index, chunk) in address.as_bytes().chunks_exact(8).enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        if bytes[..10] == [0; 10] && bytes[10..12] == [0xff, 0xff] {
            let word =
                u32::from_str_radix(std::str::from_utf8(&address.as_bytes()[24..32]).ok()?, 16)
                    .ok()?;
            return Some((IpAddr::V4(word.swap_bytes().into()), port));
        }
        return Some((IpAddr::V6(bytes.into()), port));
    }
    if address.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(address, 16).ok()?;
    Some((IpAddr::V4(word.swap_bytes().into()), port))
}

pub(crate) type SharedConntrack = Arc<RwLock<Arc<ConntrackContext>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConntrackAvailability {
    Available { path: String, entries: usize },
    Unavailable { reason: String },
}

pub(crate) fn probe_availability() -> ConntrackAvailability {
    probe_availability_at(&[
        std::path::Path::new("/proc/net/nf_conntrack"),
        std::path::Path::new("/proc/net/ip_conntrack"),
    ])
}

pub(crate) fn probe_availability_at(paths: &[&std::path::Path]) -> ConntrackAvailability {
    let mut last_error: Option<(String, std::io::Error)> = None;
    for path in paths {
        match File::open(path) {
            Ok(file) => {
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut line = String::with_capacity(256);
                let mut entries = 0usize;
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            return ConntrackAvailability::Available {
                                path: path.display().to_string(),
                                entries,
                            };
                        }
                        Ok(_) => {
                            if !line.trim().is_empty() {
                                entries += 1;
                            }
                        }
                        Err(error) => {
                            last_error = Some((path.display().to_string(), error));
                            break;
                        }
                    }
                }
            }
            Err(error) => {
                last_error = Some((path.display().to_string(), error));
            }
        }
    }
    let reason = match last_error {
        Some((path, error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            format!(
                "{path} permission denied; grant CAP_DAC_READ_SEARCH or root to resolve NAT clients"
            )
        }
        Some((path, error)) if error.kind() == std::io::ErrorKind::NotFound => {
            format!(
                "{path} not found; load nf_conntrack (modprobe nf_conntrack) or check CONFIG_NF_CONNTRACK_PROCFS if this gateway performs NAT"
            )
        }
        Some((path, error)) => format!("{path}: {error}"),
        None => "no conntrack procfs paths configured".to_owned(),
    };
    ConntrackAvailability::Unavailable { reason }
}

impl ConntrackContext {
    pub fn discover() -> Self {
        for path in ["/proc/net/nf_conntrack", "/proc/net/ip_conntrack"] {
            if let Ok(file) = File::open(path) {
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut context = Self::default();
                let mut line = String::with_capacity(256);
                let mut read_ok = true;
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if let Some(entry) = parse_entry(&line) {
                                context.insert(entry);
                            }
                        }
                        Err(_) => {
                            read_ok = false;
                            break;
                        }
                    }
                }
                if read_ok {
                    return context;
                }
            }
        }
        Self::default()
    }

    pub fn parse(contents: &str) -> Self {
        let mut context = Self::default();
        for line in contents.lines() {
            if let Some(entry) = parse_entry(line) {
                context.insert(entry);
            }
        }
        context
    }

    fn insert(&mut self, entry: ConntrackEntry) {
        let Ok(index) = u32::try_from(self.entries.len()) else {
            return;
        };
        self.entries.push(entry);
        self.observed.insert(entry.original, index);
        self.observed.insert(entry.reply, index);
        self.observed.insert(reverse(entry.reply), index);
        self.observed.insert(reverse(entry.original), index);
    }

    pub fn resolve(&self, key: &FlowKey) -> Option<ConntrackEntry> {
        let tuple = FlowTuple::from_key(key)?;
        self.resolve_tuple(&tuple)
    }

    fn resolve_tuple(&self, tuple: &FlowTuple) -> Option<ConntrackEntry> {
        self.observed
            .get(tuple)
            .and_then(|&index| self.entries.get(index as usize).copied())
    }

    pub fn len(&self) -> usize {
        self.observed.len()
    }
}

impl FlowTuple {
    fn from_key(key: &FlowKey) -> Option<Self> {
        let (source, destination) = key.addresses()?;
        Some(Self {
            protocol: key.protocol,
            source,
            source_port: key.source_port,
            destination,
            destination_port: key.destination_port,
        })
    }
}

fn reverse(tuple: FlowTuple) -> FlowTuple {
    FlowTuple {
        protocol: tuple.protocol,
        source: tuple.destination,
        source_port: tuple.destination_port,
        destination: tuple.source,
        destination_port: tuple.source_port,
    }
}

#[derive(Default)]
struct RawTuple<'a> {
    src: Option<&'a str>,
    dst: Option<&'a str>,
    sport: Option<&'a str>,
    dport: Option<&'a str>,
}

impl RawTuple<'_> {
    fn into_flow_tuple(self, protocol: u8) -> Option<FlowTuple> {
        Some(FlowTuple {
            protocol,
            source: self.src?.parse().ok()?,
            destination: self.dst?.parse().ok()?,
            source_port: self.sport.and_then(|value| value.parse().ok()).unwrap_or(0),
            destination_port: self.dport.and_then(|value| value.parse().ok()).unwrap_or(0),
        })
    }
}

fn parse_entry(line: &str) -> Option<ConntrackEntry> {
    let mut protocol = None;
    let mut tuple_idx = 0usize;
    let mut tuples = [RawTuple::default(), RawTuple::default()];
    for field in line.split_whitespace() {
        if protocol.is_none() {
            protocol = match field {
                "tcp" => Some(6),
                "udp" => Some(17),
                "icmp" => Some(1),
                "icmpv6" => Some(58),
                _ => None,
            };
            if protocol.is_some() {
                continue;
            }
        }
        let Some((name, value)) = field.split_once('=') else {
            continue;
        };
        if name == "src" && tuples[tuple_idx].src.is_some() {
            tuple_idx += 1;
            if tuple_idx >= 2 {
                break;
            }
        }
        let current = &mut tuples[tuple_idx];
        match name {
            "src" => current.src = Some(value),
            "dst" => current.dst = Some(value),
            "sport" => current.sport = Some(value),
            "dport" => current.dport = Some(value),
            _ => {}
        }
    }
    let protocol = protocol?;
    if tuple_idx == 0 {
        return None;
    }
    let [raw_orig, raw_reply] = tuples;
    let original = raw_orig.into_flow_tuple(protocol)?;
    let reply = raw_reply.into_flow_tuple(protocol)?;
    Some(ConntrackEntry {
        original,
        reply,
        source_nat: original.source != reply.destination,
        destination_nat: original.destination != reply.source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_established_proxy_listener_connection_by_exact_client_tuple() {
        let contents = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0411 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n   1: 0802A8C0:0411 5802A8C0:D2EC 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0\n";
        let mut context = ProxySocketContext::default();
        context.insert_contents(contents, false);
        assert_eq!(
            context.lookup("192.168.2.88".parse().unwrap(), 0xD2EC),
            Some(("192.168.2.8".parse().unwrap(), 0x0411))
        );
    }

    #[test]
    fn parses_ipv4_mapped_proxy_socket_from_tcp6() {
        let contents = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:0411 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n   1: 0000000000000000FFFF00000802A8C0:0411 0000000000000000FFFF00005802A8C0:D2EC 01 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0\n";
        let mut context = ProxySocketContext::default();
        context.insert_contents(contents, true);
        assert_eq!(
            context.lookup("192.168.2.88".parse().unwrap(), 0xD2EC),
            Some(("192.168.2.8".parse().unwrap(), 0x0411))
        );
    }

    #[test]
    fn parses_nat_and_maps_translated_tuple_to_original_client() {
        let context = ConntrackContext::parse(
            "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.2.100 dst=1.1.1.1 sport=50000 dport=443 src=1.1.1.1 dst=192.168.2.8 sport=443 dport=50000 [ASSURED]",
        );
        let entry = context
            .resolve_tuple(&FlowTuple {
                protocol: 6,
                source: "192.168.2.8".parse().unwrap(),
                source_port: 50000,
                destination: "1.1.1.1".parse().unwrap(),
                destination_port: 443,
            })
            .unwrap();
        assert_eq!(
            entry.original.source,
            "192.168.2.100".parse::<IpAddr>().unwrap()
        );
        assert!(entry.source_nat);
    }

    #[test]
    fn probes_conntrack_availability_for_present_and_missing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nf_conntrack");
        let unavailable = probe_availability_at(&[missing.as_path()]);
        assert!(matches!(
            unavailable,
            ConntrackAvailability::Unavailable { ref reason } if reason.contains("nf_conntrack")
        ));

        let present = dir.path().join("present_conntrack");
        fs::write(
            &present,
            "ipv4 2 tcp 6 431999 ESTABLISHED src=192.168.2.100 dst=1.1.1.1 sport=50000 dport=443 src=1.1.1.1 dst=192.168.2.8 sport=443 dport=50000 [ASSURED]\n",
        )
        .unwrap();
        let available = probe_availability_at(&[missing.as_path(), present.as_path()]);
        assert_eq!(
            available,
            ConntrackAvailability::Available {
                path: present.display().to_string(),
                entries: 1,
            }
        );
    }
}
