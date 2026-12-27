use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::topology::NetworkPrefix;

use super::capabilities::PolicyTopology;

pub(super) const TABLE_NAME: &str = "netqmon_policy";
const TABLE_MARKER: &str = "netqmon:managed-policy:v1";
pub(super) const RULESET_VERSION: u8 = 4;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_BLOCKED_ADDRESSES_PER_FAMILY: usize = 16_384;
const MAX_PER_CLIENT_BLOCK_COUNTER_RULES: usize = 256;
const MAX_NFT_SCRIPT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CAPTURED_STREAM_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientBlockCounters {
    pub upload_packets: u64,
    pub upload_bytes: u64,
    pub download_packets: u64,
    pub download_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NftPlan {
    pub blocked_v4: Vec<Ipv4Addr>,
    pub blocked_v6: Vec<Ipv6Addr>,
    pub mark_rules: Vec<super::mark::MarkRule>,
}

pub(crate) fn replace(topology: &PolicyTopology, plan: &NftPlan) -> Result<(), String> {
    validate_interfaces(topology)?;
    if plan.blocked_v4.len() > MAX_BLOCKED_ADDRESSES_PER_FAMILY
        || plan.blocked_v6.len() > MAX_BLOCKED_ADDRESSES_PER_FAMILY
    {
        return Err("refusing to install a policy set above the blocked-address limit".to_owned());
    }
    let previous = table_exists_and_owned()?;
    let script = render(topology, plan, previous);
    if script.len() > MAX_NFT_SCRIPT_BYTES {
        return Err("refusing to install an nft batch above the size limit".to_owned());
    }
    run_nft(&["-c", "-f", "-"], script.as_bytes())?;
    run_nft(&["-f", "-"], script.as_bytes())?;
    verify_plan(plan)
}

fn verify_plan(plan: &NftPlan) -> Result<(), String> {
    if !table_exists_and_owned()? {
        return Err("nft verification failed: the owned policy table is missing".to_owned());
    }
    let table = String::from_utf8_lossy(&run_nft_capture(&["list", "table", "inet", TABLE_NAME])?)
        .into_owned();
    for rule in &plan.mark_rules {
        let address = rule.address.to_string();
        let tag = format!("0x{:08x}", u32::from(rule.tag) << 16);
        if !table.contains(&address) || !table.contains(&tag) {
            return Err(format!(
                "nft verification failed: {} mark for {address} is missing",
                rule.direction.as_str()
            ));
        }
    }
    for address in &plan.blocked_v4 {
        if !table.contains(&address.to_string()) {
            return Err(format!(
                "nft verification failed: blocked client address {address} is missing"
            ));
        }
    }
    for address in &plan.blocked_v6 {
        if !table.contains(&address.to_string()) {
            return Err(format!(
                "nft verification failed: blocked client address {address} is missing"
            ));
        }
    }
    Ok(())
}

pub(crate) fn clear_owned() -> Result<(), String> {
    if !table_exists_and_owned()? {
        return Ok(());
    }
    let script = format!("delete table inet {TABLE_NAME}\n");
    run_nft(&["-c", "-f", "-"], script.as_bytes())?;
    run_nft(&["-f", "-"], script.as_bytes())
}

pub(crate) fn is_installed() -> Result<bool, String> {
    table_exists_and_owned()
}

pub(crate) fn read_client_block_counters() -> Result<BTreeMap<IpAddr, ClientBlockCounters>, String>
{
    if !table_exists_and_owned()? {
        return Ok(BTreeMap::new());
    }
    let table = run_nft_capture(&["list", "table", "inet", TABLE_NAME])?;
    Ok(parse_client_block_counters(&String::from_utf8_lossy(
        &table,
    )))
}

fn parse_client_block_counters(table_output: &str) -> BTreeMap<IpAddr, ClientBlockCounters> {
    const PREFIX: &str = "comment \"netqmon:client-block:";
    let mut totals = BTreeMap::<IpAddr, ClientBlockCounters>::new();
    for line in table_output.lines() {
        let Some(comment_start) = line.find(PREFIX) else {
            continue;
        };
        let rest = &line[comment_start + PREFIX.len()..];
        let Some(comment_end) = rest.find('"') else {
            continue;
        };
        let Some((direction, address_text)) = rest[..comment_end].split_once(':') else {
            continue;
        };
        let Ok(address) = address_text.parse::<IpAddr>() else {
            continue;
        };
        let fields = line[..comment_start].split_whitespace().collect::<Vec<_>>();
        let Some(counter_idx) = fields.iter().position(|field| *field == "counter") else {
            continue;
        };
        if fields.get(counter_idx + 1) != Some(&"packets")
            || fields.get(counter_idx + 3) != Some(&"bytes")
        {
            continue;
        }
        let (Some(packets), Some(bytes)) = (
            fields
                .get(counter_idx + 2)
                .and_then(|value| value.parse::<u64>().ok()),
            fields
                .get(counter_idx + 4)
                .and_then(|value| value.parse::<u64>().ok()),
        ) else {
            continue;
        };
        let entry = totals.entry(address).or_default();
        match direction {
            "upload" => {
                entry.upload_packets = entry.upload_packets.saturating_add(packets);
                entry.upload_bytes = entry.upload_bytes.saturating_add(bytes);
            }
            "download" => {
                entry.download_packets = entry.download_packets.saturating_add(packets);
                entry.download_bytes = entry.download_bytes.saturating_add(bytes);
            }
            _ => {}
        }
    }
    totals
}

fn table_exists_and_owned() -> Result<bool, String> {
    let tables = run_nft_capture(&["list", "tables"])?;
    let exists = String::from_utf8_lossy(&tables)
        .lines()
        .any(|line| line.trim() == format!("table inet {TABLE_NAME}"));
    if !exists {
        return Ok(false);
    }
    let table = run_nft_capture(&["list", "table", "inet", TABLE_NAME])?;
    let table = String::from_utf8_lossy(&table);
    if !table.contains(TABLE_MARKER) {
        return Err(
            "refusing to replace inet netqmon_policy because its ownership marker is missing"
                .to_owned(),
        );
    }
    Ok(true)
}

fn validate_interfaces(topology: &PolicyTopology) -> Result<(), String> {
    if !topology.supported {
        return Err(
            "refusing to install policy rules on an unsupported policy topology".to_owned(),
        );
    }
    for name in topology
        .lan_interfaces
        .iter()
        .chain(topology.wan_interfaces.iter())
    {
        if name.is_empty()
            || name.len() > 15
            || !name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-')
            })
        {
            return Err(format!(
                "interface name {name:?} cannot be safely represented in nft syntax"
            ));
        }
    }
    if topology.lan_interfaces.is_empty() || topology.wan_interfaces.is_empty() {
        return Err(
            "refusing to install policy rules without verified LAN and WAN interfaces".to_owned(),
        );
    }
    if topology.internal_networks.is_empty() {
        return Err(
            "refusing to install policy rules without verified internal networks".to_owned(),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn render(topology: &PolicyTopology, plan: &NftPlan, delete_previous: bool) -> String {
    let mut output = String::new();
    if delete_previous {
        output.push_str(&format!("delete table inet {TABLE_NAME}\n"));
    }
    output.push_str(&format!(
        "table inet {TABLE_NAME} {{\n  comment \"{TABLE_MARKER}\"\n"
    ));
    set_ifnames(&mut output, "managed_lan", &topology.lan_interfaces);
    set_ifnames(&mut output, "wan_egress", &topology.wan_interfaces);
    set_networks(
        &mut output,
        "internal_v4",
        "ipv4_addr",
        topology
            .internal_networks
            .iter()
            .filter(|value| value.contains('.'))
            .map(String::as_str),
    );
    set_networks(
        &mut output,
        "internal_v6",
        "ipv6_addr",
        topology
            .internal_networks
            .iter()
            .filter(|value| value.contains(':'))
            .map(String::as_str),
    );
    set_addresses(
        &mut output,
        "blocked_clients_v4",
        "ipv4_addr",
        plan.blocked_v4.iter().map(ToString::to_string),
    );
    set_addresses(
        &mut output,
        "blocked_clients_v6",
        "ipv6_addr",
        plan.blocked_v6.iter().map(ToString::to_string),
    );
    let emit_per_client_counters = plan.blocked_v4.len().saturating_add(plan.blocked_v6.len())
        <= MAX_PER_CLIENT_BLOCK_COUNTER_RULES;
    // Before conntrack/NAT and transparent-proxy mangle hooks: evaluate the
    // client's original Internet destination, not the redirected local socket.
    output.push_str(concat!(
        "  chain prerouting_guard {\n    type filter hook prerouting priority -305; policy accept;\n",
        "    iifname != @managed_lan return\n",
        "    ip saddr != @blocked_clients_v4 return\n",
        "    ip6 saddr != @blocked_clients_v6 return\n",
        "    iifname @managed_lan fib daddr type local return comment \"netqmon preserves router services\"\n",
        "    iifname @managed_lan ip daddr { 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } return comment \"netqmon preserves IPv4 link traffic\"\n",
        "    iifname @managed_lan ip6 daddr { fe80::/10, ff00::/8 } return comment \"netqmon preserves IPv6 link traffic\"\n",
    ));
    if emit_per_client_counters {
        for address in &plan.blocked_v4 {
            let _ = writeln!(
                output,
                "    iifname @managed_lan ip saddr {address} ip daddr != @internal_v4 counter comment \"netqmon:client-block:upload:{address}\""
            );
        }
    }
    output.push_str(
        "    iifname @managed_lan ip saddr @blocked_clients_v4 ip daddr != @internal_v4 counter drop comment \"netqmon pre-proxy client Internet block\"\n",
    );
    if topology.ipv6_coverage {
        if emit_per_client_counters {
            for address in &plan.blocked_v6 {
                let _ = writeln!(
                    output,
                    "    iifname @managed_lan ip6 saddr {address} ip6 daddr != @internal_v6 counter comment \"netqmon:client-block:upload:{address}\""
                );
            }
        }
        output.push_str(
            "    iifname @managed_lan ip6 saddr @blocked_clients_v6 ip6 daddr != @internal_v6 counter drop comment \"netqmon pre-proxy IPv6 client Internet block\"\n",
        );
    }
    output.push_str("  }\n");
    output.push_str(
        "  chain forward_guard {\n    type filter hook forward priority -5; policy accept;\n",
    );
    if topology.is_one_arm_router() && !plan.mark_rules.is_empty() {
        for (family, internal) in [("ip", "internal_v4"), ("ip6", "internal_v6")] {
            let _ = write!(
                output,
                "    iifname @managed_lan oifname @wan_egress {family} saddr @{internal} {family} daddr != @{internal} meta mark set (meta mark & 0x0000ffff) comment \"netqmon shared upload fallback\"\n    iifname @managed_lan oifname @wan_egress {family} daddr @{internal} {family} saddr != @{internal} meta mark set ((meta mark & 0x0000ffff) | 0x01000000) comment \"netqmon shared download fallback\"\n"
            );
        }
    }
    for rule in &plan.mark_rules {
        output.push_str(&rule.render());
    }
    output.push_str(
        "    icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept comment \"netqmon preserves IPv6 neighbor discovery\"\n",
    );
    if emit_per_client_counters {
        for address in &plan.blocked_v4 {
            let _ = writeln!(
                output,
                "    iifname @managed_lan oifname @wan_egress ip saddr {address} ip daddr != @internal_v4 counter comment \"netqmon:client-block:upload:{address}\""
            );
            let _ = writeln!(
                output,
                "    iifname @wan_egress oifname @managed_lan ip daddr {address} ip saddr != @internal_v4 counter comment \"netqmon:client-block:download:{address}\""
            );
        }
    }
    output.push_str(
        "    iifname @managed_lan oifname @wan_egress ip saddr @blocked_clients_v4 ip daddr != @internal_v4 counter drop comment \"netqmon outbound client Internet block\"\n",
    );
    output.push_str(
        "    iifname @wan_egress oifname @managed_lan ip daddr @blocked_clients_v4 ip saddr != @internal_v4 counter drop comment \"netqmon inbound client Internet block\"\n",
    );
    if topology.ipv6_coverage {
        if emit_per_client_counters {
            for address in &plan.blocked_v6 {
                let _ = writeln!(
                    output,
                    "    iifname @managed_lan oifname @wan_egress ip6 saddr {address} ip6 daddr != @internal_v6 ip6 daddr != fe80::/10 counter comment \"netqmon:client-block:upload:{address}\""
                );
                let _ = writeln!(
                    output,
                    "    iifname @wan_egress oifname @managed_lan ip6 daddr {address} ip6 saddr != @internal_v6 ip6 saddr != fe80::/10 counter comment \"netqmon:client-block:download:{address}\""
                );
            }
        }
        output.push_str(
            "    iifname @managed_lan oifname @wan_egress ip6 saddr @blocked_clients_v6 ip6 daddr != @internal_v6 ip6 daddr != fe80::/10 counter drop comment \"netqmon outbound IPv6 client Internet block\"\n",
        );
        output.push_str(
            "    iifname @wan_egress oifname @managed_lan ip6 daddr @blocked_clients_v6 ip6 saddr != @internal_v6 ip6 saddr != fe80::/10 counter drop comment \"netqmon inbound IPv6 client Internet block\"\n",
        );
    }
    output.push_str("  }\n");
    // REDIRECT replies originate locally and bypass forward. After reverse
    // source NAT (priority 100), their original Internet source is visible
    // again; preserve real router/LAN services while blocking proxy downloads.
    output.push_str(concat!(
        "  chain postrouting_guard {\n    type filter hook postrouting priority 110; policy accept;\n",
        "    oifname != @managed_lan return\n",
        "    ip daddr != @blocked_clients_v4 return\n",
        "    ip6 daddr != @blocked_clients_v6 return\n",
        "    oifname @managed_lan fib saddr type local return comment \"netqmon preserves router replies\"\n",
        "    oifname @managed_lan ip saddr 169.254.0.0/16 return comment \"netqmon preserves IPv4 link replies\"\n",
        "    oifname @managed_lan ip6 saddr fe80::/10 return comment \"netqmon preserves IPv6 link replies\"\n",
    ));
    if emit_per_client_counters {
        for address in &plan.blocked_v4 {
            let _ = writeln!(
                output,
                "    oifname @managed_lan ip daddr {address} ip saddr != @internal_v4 counter comment \"netqmon:client-block:download:{address}\""
            );
        }
    }
    output.push_str(
        "    oifname @managed_lan ip daddr @blocked_clients_v4 ip saddr != @internal_v4 counter drop comment \"netqmon post-proxy client Internet block\"\n",
    );
    if topology.ipv6_coverage {
        if emit_per_client_counters {
            for address in &plan.blocked_v6 {
                let _ = writeln!(
                    output,
                    "    oifname @managed_lan ip6 daddr {address} ip6 saddr != @internal_v6 counter comment \"netqmon:client-block:download:{address}\""
                );
            }
        }
        output.push_str(
            "    oifname @managed_lan ip6 daddr @blocked_clients_v6 ip6 saddr != @internal_v6 counter drop comment \"netqmon post-proxy IPv6 client Internet block\"\n",
        );
    }
    output.push_str("  }\n}\n");
    output
}

fn set_ifnames(output: &mut String, name: &str, values: &[String]) {
    output.push_str(&format!("  set {name} {{ type ifname;\n"));
    if !values.is_empty() {
        output.push_str("    elements = { ");
        output.push_str(
            &values
                .iter()
                .map(|value| format!("\"{value}\""))
                .collect::<Vec<_>>()
                .join(", "),
        );
        output.push_str(" }\n");
    }
    output.push_str("  }\n");
}

fn set_networks<'a>(
    output: &mut String,
    name: &str,
    kind: &str,
    values: impl Iterator<Item = &'a str>,
) {
    output.push_str(&format!("  set {name} {{ type {kind}; flags interval;\n"));
    let values = compact_networks(values);
    if !values.is_empty() {
        output.push_str("    elements = { ");
        output.push_str(&values.join(", "));
        output.push_str(" }\n");
    }
    output.push_str("  }\n");
}

fn compact_networks<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut networks = Vec::new();
    let mut invalid = Vec::new();
    for value in values {
        if let Ok(network) = value.parse::<NetworkPrefix>() {
            networks.push(network);
        } else {
            invalid.push(value.to_owned());
        }
    }
    networks.sort_by_key(|network| {
        (
            network.network.is_ipv6(),
            network.prefix_length,
            network.network,
        )
    });

    let mut compacted = Vec::<NetworkPrefix>::new();
    for network in networks {
        if compacted
            .iter()
            .any(|parent| parent.contains(network.network))
        {
            continue;
        }
        compacted.push(network);
    }
    compacted.sort_by_key(|network| (network.network, network.prefix_length));

    compacted
        .into_iter()
        .map(|network| network.to_string())
        .chain(invalid)
        .collect()
}

fn set_addresses(
    output: &mut String,
    name: &str,
    kind: &str,
    values: impl Iterator<Item = String>,
) {
    output.push_str(&format!("  set {name} {{ type {kind};\n"));
    let values = values.collect::<Vec<_>>();
    if !values.is_empty() {
        output.push_str("    elements = { ");
        output.push_str(&values.join(", "));
        output.push_str(" }\n");
    }
    output.push_str("  }\n");
}

fn drain_stream(mut reader: impl std::io::Read) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if captured.len() < MAX_CAPTURED_STREAM_BYTES {
                    let keep = read.min(MAX_CAPTURED_STREAM_BYTES - captured.len());
                    captured.extend_from_slice(&chunk[..keep]);
                }
            }
        }
    }
    captured
}

fn run_command_with_timeout(
    binary: &str,
    args: &[&str],
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, String> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("start {binary}: {error}"))?;
    let stdout_reader = child
        .stdout
        .take()
        .map(|stdout| thread::spawn(move || drain_stream(stdout)));
    let stderr_reader = child
        .stderr
        .take()
        .map(|stderr| thread::spawn(move || drain_stream(stderr)));
    let stdin_writer = match (input, child.stdin.take()) {
        (Some(bytes), Some(mut stdin)) => {
            let owned = bytes.to_vec();
            Some(thread::spawn(move || stdin.write_all(&owned)))
        }
        _ => None,
    };

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < timeout => thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(writer) = stdin_writer {
                    let _ = writer.join();
                }
                if let Some(reader) = stdout_reader {
                    let _ = reader.join();
                }
                if let Some(reader) = stderr_reader {
                    let _ = reader.join();
                }
                return Err(format!(
                    "{binary} {} exceeded the five-second timeout",
                    args.join(" ")
                ));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(writer) = stdin_writer {
                    let _ = writer.join();
                }
                if let Some(reader) = stdout_reader {
                    let _ = reader.join();
                }
                if let Some(reader) = stderr_reader {
                    let _ = reader.join();
                }
                return Err(format!("wait for {binary}: {error}"));
            }
        }
    };

    let stdin_result = stdin_writer.and_then(|writer| writer.join().ok());
    let stdout = stdout_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    if status.success()
        && let Some(Err(error)) = stdin_result
    {
        return Err(format!("send {binary} transaction: {error}"));
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn run_nft(args: &[&str], input: &[u8]) -> Result<(), String> {
    let output = run_command_with_timeout("nft", args, Some(input), COMMAND_TIMEOUT)?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "nft {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn run_nft_capture(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = run_command_with_timeout("nft", args, None, COMMAND_TIMEOUT)?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    Err(format!(
        "nft {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topology() -> PolicyTopology {
        PolicyTopology {
            supported: true,
            reason_code: None,
            reason: None,
            capabilities: netqmon_protocol::policy::PolicyCapabilities::unsupported(),
            client_limit_reason_code: None,
            client_limit_reason: None,
            lan_interfaces: vec!["br-lan".to_owned()],
            wan_interfaces: vec!["eth0".to_owned()],
            wan_shaping_interface: None,
            lan_ifindex: Some(1),
            wan_ifindex: Some(2),
            lan_capacity_bps: Some(100_000_000),
            wan_capacity_bps: Some(100_000_000),
            internal_networks: vec!["192.168.1.0/24".to_owned(), "fd00::/64".to_owned()],
            neighbor_bindings: Vec::new(),
            ipv6_coverage: true,
        }
    }

    #[test]
    fn generated_table_guards_proxy_paths_and_preserves_local_services() {
        let script = render(
            &topology(),
            &NftPlan {
                blocked_v4: vec!["192.168.1.42".parse().unwrap()],
                blocked_v6: vec!["fd00::42".parse().unwrap()],
                mark_rules: Vec::new(),
            },
            true,
        );
        assert!(script.starts_with("delete table inet netqmon_policy"));
        assert!(script.contains(TABLE_MARKER));
        assert!(script.contains("hook forward priority -5; policy accept"));
        assert!(script.contains("hook prerouting priority -305; policy accept"));
        assert!(script.contains("hook postrouting priority 110; policy accept"));
        assert!(script.contains("fib daddr type local return"));
        assert!(script.contains("fib saddr type local return"));
        assert!(script.contains("ip6 daddr { fe80::/10, ff00::/8 } return"));
        assert!(script.contains("255.255.255.255 } return"));
        assert!(
            script.contains("ip saddr @blocked_clients_v4 ip daddr != @internal_v4 counter drop")
        );
        assert!(
            script.contains("ip daddr @blocked_clients_v4 ip saddr != @internal_v4 counter drop")
        );
        assert!(script.contains("192.168.1.42"));
        assert!(script.contains("fd00::42"));
        assert!(script.contains("nd-neighbor-solicit"));
        assert!(!script.contains("flush ruleset"));
        assert!(!script.contains("hook input"));
    }

    #[test]
    fn incomplete_ipv6_coverage_does_not_install_ipv6_proxy_blocks() {
        let mut topology = topology();
        topology.ipv6_coverage = false;
        let script = render(&topology, &NftPlan::default(), false);
        assert!(!script.contains("ip6 saddr @blocked_clients_v6"));
        assert!(!script.contains("ip6 daddr @blocked_clients_v6"));
        assert!(script.contains("ip6 daddr { fe80::/10, ff00::/8 } return"));
    }

    #[test]
    fn interval_sets_compact_contained_ipv4_and_ipv6_networks() {
        let mut topology = topology();
        topology.internal_networks = vec![
            "192.168.0.0/16".to_owned(),
            "192.168.1.0/24".to_owned(),
            "2001:db8:1::/64".to_owned(),
            "2001:db8:1::1/128".to_owned(),
        ];

        let script = render(&topology, &NftPlan::default(), false);

        assert!(script.contains("elements = { 192.168.0.0/16 }"));
        assert!(script.contains("elements = { 2001:db8:1::/64 }"));
        assert!(!script.contains("192.168.1.0/24"));
        assert!(!script.contains("2001:db8:1::1/128"));
    }

    #[test]
    fn interface_names_are_restricted_before_being_quoted() {
        let mut unsafe_topology = topology();
        unsafe_topology.lan_interfaces = vec!["lan\"; flush ruleset".to_owned()];
        assert!(validate_interfaces(&unsafe_topology).is_err());
    }

    #[test]
    #[ignore = "requires root in an isolated Linux network namespace"]
    fn applies_agent_owned_policy_from_test_namespace_neighbors() {
        use std::net::IpAddr;

        match std::env::var("NETQMON_POLICY_NETNS_ACTION").as_deref() {
            Ok("clear") => {
                clear_owned().expect("clear the Agent-owned policy table");
                println!("PASS: Agent nft executor removed its owned table");
            }
            Ok("replace") => {
                let neighbor_rows: Vec<(String, String)> = serde_json::from_str(
                    &std::env::var("NETQMON_POLICY_NETNS_NEIGHBORS")
                        .expect("test must provide live namespace neighbors as JSON"),
                )
                .expect("parse test namespace neighbors");
                let neighbors = neighbor_rows
                    .into_iter()
                    .map(|(mac, address)| {
                        (
                            mac,
                            address
                                .parse::<IpAddr>()
                                .expect("neighbor address must be an IP address"),
                        )
                    })
                    .collect::<Vec<_>>();
                let blocked_mac = std::env::var("NETQMON_POLICY_NETNS_BLOCK_MAC")
                    .expect("test must provide the policy client MAC");
                let addresses =
                    super::super::identity::ClientAddresses::from_neighbors(neighbors.clone())
                        .resolve(&blocked_mac)
                        .expect("policy MAC must resolve unambiguously in the router namespace");
                let mut test_topology = topology();
                test_topology.lan_interfaces =
                    vec![std::env::var("NETQMON_POLICY_NETNS_LAN").expect("test LAN interface")];
                test_topology.wan_interfaces =
                    vec![std::env::var("NETQMON_POLICY_NETNS_WAN").expect("test WAN interface")];
                test_topology.internal_networks = vec![
                    std::env::var("NETQMON_POLICY_NETNS_INTERNAL_V4")
                        .expect("test internal IPv4 network"),
                    std::env::var("NETQMON_POLICY_NETNS_INTERNAL_V6")
                        .expect("test internal IPv6 network"),
                ];
                test_topology.neighbor_bindings = neighbors;
                test_topology.ipv6_coverage = true;
                let plan = NftPlan {
                    blocked_v4: addresses
                        .iter()
                        .filter_map(|address| match address {
                            IpAddr::V4(address) => Some(*address),
                            IpAddr::V6(_) => None,
                        })
                        .collect(),
                    blocked_v6: addresses
                        .iter()
                        .filter_map(|address| match address {
                            IpAddr::V4(_) => None,
                            IpAddr::V6(address) => Some(*address),
                        })
                        .collect(),
                    mark_rules: Vec::new(),
                };
                replace(&test_topology, &plan)
                    .expect("apply and verify policy inside the isolated namespace");
                println!(
                    "PASS: Agent nft executor applied policy for {blocked_mac} to {} live address(es)",
                    addresses.len()
                );
            }
            other => panic!("NETQMON_POLICY_NETNS_ACTION must be replace or clear, got {other:?}"),
        }
    }

    #[test]
    fn refuses_unsupported_topology_or_empty_internal_networks_even_with_interfaces() {
        let mut unsupported = PolicyTopology::unsupported(
            "unsupported_offload",
            "software or hardware flow offloading is enabled",
        );
        unsupported.lan_interfaces = vec!["eth1".to_owned(), "eth2".to_owned()];
        unsupported.wan_interfaces = vec!["eth7".to_owned()];
        let err = validate_interfaces(&unsupported).unwrap_err();
        assert!(err.contains("unsupported policy topology"), "got: {err}");

        let mut no_internal = topology();
        no_internal.internal_networks.clear();
        let err = validate_interfaces(&no_internal).unwrap_err();
        assert!(err.contains("internal networks"), "got: {err}");
    }

    #[test]
    fn command_runner_drains_large_stdout_and_stderr_without_pipe_deadlock() {
        let output = run_command_with_timeout(
            "sh",
            &[
                "-c",
                "head -c 131072 /dev/zero | tr '\\0' 'a'; head -c 131072 /dev/zero | tr '\\0' 'b' >&2",
            ],
            None,
            Duration::from_secs(5),
        )
        .expect("large stdout and stderr must not deadlock");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 131_072);
        assert_eq!(output.stderr.len(), 131_072);
    }

    #[test]
    fn parses_and_aggregates_per_client_block_drop_counters() {
        let sample = r#"
table inet netqmon_policy {
    comment "netqmon:managed-policy:v1"
    chain prerouting_guard {
        iifname @managed_lan ip saddr 192.168.1.42 ip daddr != @internal_v4 counter packets 10 bytes 1200 comment "netqmon:client-block:upload:192.168.1.42"
        iifname @managed_lan ip6 saddr fd00::42 ip6 daddr != @internal_v6 counter packets 3 bytes 300 comment "netqmon:client-block:upload:fd00::42"
    }
    chain forward_guard {
        iifname @managed_lan oifname @wan_egress ip saddr 192.168.1.42 ip daddr != @internal_v4 counter packets 2 bytes 240 comment "netqmon:client-block:upload:192.168.1.42"
        iifname @wan_egress oifname @managed_lan ip daddr 192.168.1.42 ip saddr != @internal_v4 counter packets 5 bytes 500 comment "netqmon:client-block:download:192.168.1.42"
    }
    chain postrouting_guard {
        oifname @managed_lan ip daddr 192.168.1.42 ip saddr != @internal_v4 counter packets 4 bytes 400 comment "netqmon:client-block:download:192.168.1.42"
    }
}
"#;
        let parsed = parse_client_block_counters(sample);
        let v4 = parsed[&"192.168.1.42".parse::<IpAddr>().unwrap()];
        assert_eq!(
            v4,
            ClientBlockCounters {
                upload_packets: 12,
                upload_bytes: 1_440,
                download_packets: 9,
                download_bytes: 900,
            }
        );
        let v6 = parsed[&"fd00::42".parse::<IpAddr>().unwrap()];
        assert_eq!(
            v6,
            ClientBlockCounters {
                upload_packets: 3,
                upload_bytes: 300,
                download_packets: 0,
                download_bytes: 0,
            }
        );
    }
}
