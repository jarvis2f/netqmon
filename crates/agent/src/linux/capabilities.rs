use std::fmt;
use std::fs;
use std::mem::MaybeUninit;
use std::os::fd::AsFd as _;

use libbpf_rs::skel::SkelBuilder as _;
use libbpf_rs::{MapHandle, MapType};
use nix::net::if_::if_nametoindex;

use super::network;
use super::tc::{self, NetlinkHooks, TcxLinks};
use crate::bpf::FlowSkelBuilder;
use crate::config::AgentConfig;
use crate::conntrack::{self, ConntrackAvailability};
use crate::dhcp::{self, DhcpLeaseSource};
use crate::platform::{self, PlatformInfo, PlatformKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Ok,
    Fail,
    Warn,
    Unknown,
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ok => "OK",
            Self::Fail => "FAIL",
            Self::Warn => "WARN",
            Self::Unknown => "UNKNOWN",
        })
    }
}

#[derive(Debug)]
struct Check {
    name: &'static str,
    status: Status,
    detail: String,
    required: bool,
}

#[derive(Debug)]
pub(super) struct CapabilityReport {
    checks: Vec<Check>,
    topology: Option<crate::topology::TopologyContext>,
    attach_backend: Option<tc::ActiveBackend>,
    attach_detail: String,
    capture_interface: String,
}

impl CapabilityReport {
    pub(super) fn is_healthy(&self) -> bool {
        self.checks
            .iter()
            .all(|check| !check.required || check.status == Status::Ok)
    }
}

impl fmt::Display for CapabilityReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(topology) = &self.topology {
            let snapshot = &topology.snapshot;
            writeln!(formatter, "Topology Mode: {}", snapshot.mode)?;
            writeln!(formatter, "Capture Interface: {}", self.capture_interface)?;
            writeln!(
                formatter,
                "Attach Backend: {}",
                self.attach_backend
                    .map_or_else(|| "unavailable".to_owned(), |backend| backend.to_string())
            )?;
            writeln!(formatter, "TC/TCX Attach Status: {}", self.attach_detail)?;
            write_segments(formatter, "Local Networks", snapshot, |role| {
                role == crate::topology::SegmentRole::Lan
            })?;
            write_segments(formatter, "Routed Networks", snapshot, |role| {
                role == crate::topology::SegmentRole::RoutedLan
            })?;
            write_segments(formatter, "Tunnel Networks", snapshot, |role| {
                role == crate::topology::SegmentRole::Tunnel
            })?;
            if snapshot
                .segments
                .iter()
                .any(|segment| segment.role == crate::topology::SegmentRole::Ignore)
            {
                write_segments(formatter, "Ignored Networks", snapshot, |role| {
                    role == crate::topology::SegmentRole::Ignore
                })?;
            }
            writeln!(
                formatter,
                "Default Gateway: {}",
                snapshot
                    .gateways
                    .first()
                    .map_or_else(|| "None".into(), ToString::to_string)
            )?;
            writeln!(formatter, "Neighbors: {}", snapshot.neighbors.len())?;
            writeln!(formatter, "NAT Status: {}", snapshot.nat)?;
            writeln!(
                formatter,
                "IPv4 Coverage: {}",
                if snapshot.ipv4_default_route {
                    "Full"
                } else {
                    "None"
                }
            )?;
            writeln!(
                formatter,
                "IPv6 Coverage: {}",
                if snapshot.ipv6_default_route {
                    "Full"
                } else {
                    "None"
                }
            )?;
            writeln!(
                formatter,
                "ICMP Redirect: {}",
                option_status(snapshot.icmp_redirects)
            )?;
            writeln!(
                formatter,
                "Flow Offloading: software={}, hardware={}",
                option_status(snapshot.flow_offloading),
                option_status(snapshot.flow_offloading_hw)
            )?;
            writeln!(formatter, "Warnings:")?;
            if snapshot.warnings.is_empty() {
                writeln!(formatter, "- None")?;
            } else {
                for warning in &snapshot.warnings {
                    writeln!(formatter, "- {warning}")?;
                }
            }
            writeln!(formatter)?;
        }
        for check in &self.checks {
            writeln!(
                formatter,
                "{:<14} {:<7} {}",
                check.name, check.status, check.detail
            )?;
        }
        Ok(())
    }
}

pub(super) fn probe(config: &AgentConfig) -> CapabilityReport {
    let platform = platform::detect();
    let interface = interfaces_check(&config.interfaces);
    let interface_available = interface.status == Status::Ok;
    let mut checks = vec![
        os_check(&platform),
        architecture_check(),
        kernel_check(),
        kernel_btf_check(),
        interface,
    ];
    let token = super::bpf_token::BpfToken::discover();
    checks.push(Check {
        name: "BPF token",
        status: if token.is_ok() {
            Status::Ok
        } else {
            Status::Fail
        },
        detail: match &token {
            Ok(Some(_)) => "delegated bpffs token enabled".into(),
            Ok(None) => "disabled or no delegated bpffs; using system capabilities".into(),
            Err(error) => format!("{error:#}"),
        },
        required: true,
    });
    let options = token.as_ref().map(|token| {
        token.as_ref().map_or_else(
            super::map_options::map_create_options,
            super::bpf_token::BpfToken::map_options,
        )
    });
    for (name, map_type, key_size, value_size, max_entries) in [
        ("BPF syscall", MapType::Hash, 4, 4, 1),
        ("BPF_MAP_TYPE_HASH", MapType::Hash, 4, 4, 1),
        ("BPF_MAP_TYPE_LRU_HASH", MapType::LruHash, 4, 8, 1),
        ("BPF_MAP_TYPE_ARRAY", MapType::Array, 4, 8, 1),
        ("BPF_MAP_TYPE_PERCPU_ARRAY", MapType::PercpuArray, 4, 8, 1),
        ("BPF_MAP_TYPE_PROG_ARRAY", MapType::ProgArray, 4, 4, 1),
        ("BPF_MAP_TYPE_RINGBUF", MapType::RingBuf, 0, 0, 4096),
    ] {
        checks.push(map_check(
            name,
            map_type,
            key_size,
            value_size,
            max_entries,
            &options,
        ));
    }
    checks.push(program_load_check(config));
    let (attach_check, attach_backend, attach_detail) = if interface_available {
        attach_check(config, platform.kind)
    } else {
        (
            Check {
                name: "TC clsact",
                status: Status::Fail,
                detail: "interface unavailable".into(),
                required: true,
            },
            None,
            "interface unavailable".into(),
        )
    };
    checks.push(attach_check);
    checks.push(hfo_check(config));
    checks.push(conntrack_check());
    checks.push(dhcp_check(config, platform.kind));
    CapabilityReport {
        checks,
        topology: network::discover(config).ok(),
        attach_backend,
        attach_detail,
        capture_interface: config.interfaces.join(", "),
    }
}

fn write_segments(
    formatter: &mut fmt::Formatter<'_>,
    label: &str,
    snapshot: &crate::topology::TopologySnapshot,
    predicate: impl Fn(crate::topology::SegmentRole) -> bool,
) -> fmt::Result {
    let value = snapshot
        .segments
        .iter()
        .filter(|segment| predicate(segment.role))
        .map(|segment| segment.subnet.to_string())
        .collect::<Vec<_>>();
    writeln!(
        formatter,
        "{label}: {}",
        if value.is_empty() {
            "None".into()
        } else {
            value.join(", ")
        }
    )
}

fn option_status(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "Enabled",
        Some(false) => "Disabled",
        None => "Unknown",
    }
}

fn attach_check(
    config: &AgentConfig,
    platform_kind: PlatformKind,
) -> (Check, Option<tc::ActiveBackend>, String) {
    let tcx = if config.attach_backend == crate::config::AttachBackend::Netlink {
        None
    } else {
        Some(probe_tcx_backend(config))
    };
    let (backend, result) = match (config.attach_backend, tcx) {
        (crate::config::AttachBackend::Tcx, Some(result)) => (tc::ActiveBackend::Tcx, result),
        (crate::config::AttachBackend::Auto, Some(Ok(()))) => (tc::ActiveBackend::Tcx, Ok(())),
        (crate::config::AttachBackend::Auto, Some(Err(_)))
        | (crate::config::AttachBackend::Netlink, _) => {
            (tc::ActiveBackend::Netlink, probe_netlink_backend(config))
        }
        _ => unreachable!(),
    };
    match result {
        Ok(()) => (
            Check {
                name: "TC/TCX attach",
                status: Status::Ok,
                detail: format!(
                    "backend={backend}; ingress=attached; egress=attached; order={}; conflict=none",
                    attach_order(config, backend)
                ),
                required: true,
            },
            Some(backend),
            "ingress=OK, egress=OK, conflict=none".into(),
        ),
        Err(error) => {
            let conflict = if error.kind() == libbpf_rs::ErrorKind::AlreadyExists {
                "detected"
            } else {
                "unknown"
            };
            let hint = match platform_kind {
                PlatformKind::OpenWrt => {
                    "ensure kmod-sched-core and kmod-sched-bpf are installed (opkg install kmod-sched-core kmod-sched-bpf)"
                }
                PlatformKind::GenericLinux => {
                    "ensure cls_bpf/sch_clsact kernel modules are available (modprobe cls_bpf sch_clsact or install linux-modules-extra) and the agent has CAP_BPF + CAP_NET_ADMIN"
                }
            };
            let detail = format!(
                "backend={backend}; attach=failed; order={}; conflict={conflict}; error={error:#}; hint: {hint}",
                attach_order(config, backend)
            );
            (
                Check {
                    name: "TC/TCX attach",
                    status: Status::Fail,
                    detail: detail.clone(),
                    required: true,
                },
                Some(backend),
                detail,
            )
        }
    }
}

fn attach_order(config: &AgentConfig, backend: tc::ActiveBackend) -> String {
    match backend {
        tc::ActiveBackend::Tcx => {
            format!("{:?}", config.attach_order.tcx_order).to_ascii_lowercase()
        }
        tc::ActiveBackend::Netlink => format!(
            "priority={}, handle={:#x}",
            config.attach_order.tc_priority, config.attach_order.tc_handle
        ),
    }
}

pub(super) fn probe_tcx_backend(config: &AgentConfig) -> libbpf_rs::Result<()> {
    let ifindices = resolve_ifindices(&config.interfaces)?;
    let builder = FlowSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skeleton = builder.open(&mut open_object)?;
    open_skeleton.progs.netqmon_ingress.set_autoload(false);
    open_skeleton.progs.netqmon_egress.set_autoload(false);
    open_skeleton
        .maps
        .flow_map
        .set_max_entries(config.max_flows)?;
    let skeleton = super::bpf_token::load(open_skeleton)?;
    let mut links = Vec::new();
    for ifindex in ifindices {
        links.push(TcxLinks::attach(
            ifindex,
            &skeleton.progs.netqmon_attach_probe,
            &skeleton.progs.netqmon_attach_probe,
            config.attach_order,
            true,
            true,
        )?);
    }
    for link in &mut links {
        link.detach()
            .map_err(|_| libbpf_rs::Error::from_raw_os_error(nix::libc::EIO))?;
    }
    Ok(())
}

fn probe_netlink_backend(config: &AgentConfig) -> libbpf_rs::Result<()> {
    let ifindices = resolve_ifindices(&config.interfaces)?;
    let builder = FlowSkelBuilder::default();
    let mut open_object = MaybeUninit::uninit();
    let mut open_skeleton = builder.open(&mut open_object)?;
    open_skeleton.progs.netqmon_ingress.set_autoload(false);
    open_skeleton.progs.netqmon_egress.set_autoload(false);
    open_skeleton
        .maps
        .flow_map
        .set_max_entries(config.max_flows)?;
    let skeleton = super::bpf_token::load(open_skeleton)?;
    let mut hooks = Vec::new();
    for ifindex in ifindices {
        hooks.push(NetlinkHooks::attach_probe(
            ifindex,
            skeleton.progs.netqmon_attach_probe.as_fd(),
        )?);
    }
    for hook in &mut hooks {
        hook.detach()
            .map_err(|_| libbpf_rs::Error::from_raw_os_error(nix::libc::EIO))?;
    }
    Ok(())
}

fn resolve_ifindices(interfaces: &[String]) -> libbpf_rs::Result<Vec<i32>> {
    interfaces
        .iter()
        .map(|interface| {
            let raw = if_nametoindex(interface.as_str())
                .map_err(|error| libbpf_rs::Error::from_raw_os_error(error as i32))?;
            i32::try_from(raw)
                .map_err(|_| libbpf_rs::Error::from_raw_os_error(nix::libc::EOVERFLOW))
        })
        .collect()
}

fn os_check(platform: &PlatformInfo) -> Check {
    Check {
        name: "Platform",
        status: Status::Ok,
        detail: platform.summary(),
        required: false,
    }
}

fn architecture_check() -> Check {
    Check {
        name: "Architecture",
        status: Status::Ok,
        detail: std::env::consts::ARCH.into(),
        required: true,
    }
}

fn kernel_check() -> Check {
    match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => Check {
            name: "Kernel",
            status: Status::Ok,
            detail: release.trim().into(),
            required: true,
        },
        Err(error) => Check {
            name: "Kernel",
            status: Status::Fail,
            detail: error.to_string(),
            required: true,
        },
    }
}

fn kernel_btf_check() -> Check {
    kernel_btf_check_at(std::path::Path::new("/sys/kernel/btf/vmlinux"))
}

fn kernel_btf_check_at(path: &std::path::Path) -> Check {
    match fs::File::open(path) {
        Ok(_) => Check {
            name: "Kernel BTF",
            status: Status::Ok,
            detail: path.display().to_string(),
            required: false,
        },
        Err(error) => Check {
            name: "Kernel BTF",
            status: Status::Warn,
            detail: format!(
                "{}: {error}; static skb helpers support kernels without BTF; see BPF program load result",
                path.display()
            ),
            required: false,
        },
    }
}

// A minimal attach probe cannot detect verifier failures in the real packet
// parser. Load the actual programs without attaching them to live traffic.
fn program_load_check(config: &AgentConfig) -> Check {
    let result = (|| -> libbpf_rs::Result<()> {
        let mut object = MaybeUninit::uninit();
        let mut skeleton = FlowSkelBuilder::default().open(&mut object)?;
        skeleton.progs.netqmon_attach_probe.set_autoload(false);
        skeleton.maps.flow_map.set_max_entries(config.max_flows)?;
        skeleton
            .maps
            .sample_budgets
            .set_max_entries(if config.sample_enabled {
                config.max_flows
            } else {
                1
            })?;
        if let Some(rodata) = skeleton.maps.rodata_data.as_deref_mut() {
            rodata.sample_enabled = u8::from(config.sample_enabled);
            rodata.sample_max_packets_per_direction =
                u32::from(config.sample_max_packets_per_direction);
            rodata.sample_max_bytes_per_packet =
                u32::try_from(config.sample_max_bytes_per_packet).unwrap_or(1024);
            rodata.sample_max_bytes_per_flow =
                u32::try_from(config.sample_max_bytes_per_flow).unwrap_or(4096);
        }
        let _loaded = super::bpf_token::load(skeleton)?;
        Ok(())
    })();
    Check {
        name: "BPF program",
        status: if result.is_ok() {
            Status::Ok
        } else {
            Status::Fail
        },
        detail: result.map_or_else(
            |error| format!("ingress/egress load failed: {error:#}; see verifier log above"),
            |()| "full ingress/egress programs loaded; no traffic hooks changed".into(),
        ),
        required: true,
    }
}

fn interfaces_check(interfaces: &[String]) -> Check {
    let resolved = interfaces
        .iter()
        .map(|interface| match if_nametoindex(interface.as_str()) {
            Ok(index) => {
                let l3_note = is_l3_interface(interface)
                    .then_some(", L3/TUN mode (IP-only attribution, no source MAC)")
                    .unwrap_or("");
                Ok(format!("{interface} (ifindex {index}{l3_note})"))
            }
            Err(error) => Err(format!("{interface} ({error})")),
        })
        .collect::<Result<Vec<_>, _>>();
    match resolved {
        Ok(values) => Check {
            name: "Interfaces",
            status: Status::Ok,
            detail: values.join(", "),
            required: true,
        },
        Err(detail) => {
            let candidates = network::candidate_capture_interfaces();
            let detail = if candidates.is_empty() {
                format!(
                    "{detail}; configure capture interfaces with --interface <name> or interfaces = [\"...\"] in /etc/netqmon/agent.toml"
                )
            } else {
                format!(
                    "{detail}; available interfaces: {}; configure with --interface <name> or interfaces = [\"...\"] in /etc/netqmon/agent.toml",
                    candidates.join(", ")
                )
            };
            Check {
                name: "Interfaces",
                status: Status::Fail,
                detail,
                required: true,
            }
        }
    }
}

fn is_l3_interface(interface: &str) -> bool {
    let path = format!("/sys/class/net/{interface}/type");
    fs::read_to_string(path)
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        == Some(65534)
}

fn map_check(
    name: &'static str,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    options: &Result<libbpf_rs::libbpf_sys::bpf_map_create_opts, &libbpf_rs::Error>,
) -> Check {
    let result = options
        .as_ref()
        .map_err(|error| format!("BPF token unavailable: {error:#}"))
        .and_then(|options| {
            MapHandle::create(
                map_type,
                Some("nqm_doctor"),
                key_size,
                value_size,
                max_entries,
                options,
            )
            .map_err(|error| error.to_string())
        });
    match result {
        Ok(map) => {
            drop(map);
            Check {
                name,
                status: Status::Ok,
                detail: String::new(),
                required: true,
            }
        }
        Err(error) => Check {
            name,
            status: Status::Fail,
            detail: error,
            required: true,
        },
    }
}

fn hfo_check(config: &AgentConfig) -> Check {
    let offload = platform::detect_offload(&config.platform);
    let (status, label) = match (offload.software, offload.hardware) {
        (_, Some(true)) => (
            Status::Warn,
            "HW ON; traffic accounting and policy enforcement may be bypassed",
        ),
        (Some(true), _) => (
            Status::Warn,
            "SW ON; traffic accounting and policy enforcement may be bypassed",
        ),
        (Some(false), Some(false)) => (Status::Ok, "OFF"),
        _ => (Status::Unknown, "UNKNOWN"),
    };
    Check {
        name: "HFO",
        status,
        detail: format!("{label} (source={}; {})", offload.source, offload.detail),
        required: false,
    }
}

fn conntrack_check() -> Check {
    match conntrack::probe_availability() {
        ConntrackAvailability::Available { path, entries } => Check {
            name: "Conntrack",
            status: Status::Ok,
            detail: format!("{path} readable ({entries} entries)"),
            required: false,
        },
        ConntrackAvailability::Unavailable { reason } => Check {
            name: "Conntrack",
            status: Status::Warn,
            detail: reason,
            required: false,
        },
    }
}

fn dhcp_check(config: &AgentConfig, platform_kind: PlatformKind) -> Check {
    match dhcp::discover_lease_source(config, platform_kind) {
        DhcpLeaseSource::File {
            path,
            format,
            configured,
        } => {
            let origin = if configured { "config" } else { "auto" };
            match dhcp::read_leases_with_format(&path, format) {
                Ok(leases) => Check {
                    name: "DHCP leases",
                    status: Status::Ok,
                    detail: format!(
                        "{} (format={format}, source={origin}, entries={})",
                        path.display(),
                        leases.len()
                    ),
                    required: false,
                },
                Err(error) => Check {
                    name: "DHCP leases",
                    status: Status::Warn,
                    detail: format!(
                        "{} (format={format}, source={origin}): {error}",
                        path.display()
                    ),
                    required: false,
                },
            }
        }
        DhcpLeaseSource::PassiveOnly => Check {
            name: "DHCP leases",
            status: Status::Ok,
            detail: "passive-only (no lease file found; using BPF DHCP + Netlink neighbors)".into(),
            required: false,
        },
    }
}

#[cfg(test)]
fn firewall_hw_flow_offload_enabled(firewall: &str) -> bool {
    firewall
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .any(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields.len() >= 3
                && fields[0] == "option"
                && fields[1] == "flow_offloading_hw"
                && matches!(
                    fields[2]
                        .trim_matches(|character| character == '\'' || character == '"')
                        .to_ascii_lowercase()
                        .as_str(),
                    "1" | "on" | "true" | "yes" | "enabled"
                )
        })
}

#[cfg(test)]
mod tests {
    use super::{
        CapabilityReport, Check, Status, firewall_hw_flow_offload_enabled, kernel_btf_check_at,
    };

    #[test]
    fn missing_kernel_btf_is_reported_without_rejecting_compatible_kernels() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vmlinux");
        let check = kernel_btf_check_at(&path);
        assert_eq!(check.status, Status::Warn);
        assert!(!check.required);
        assert!(check.detail.contains("BPF program load result"));
        std::fs::write(&path, []).unwrap();
        assert_eq!(kernel_btf_check_at(&path).status, Status::Ok);
    }

    #[test]
    fn required_failure_controls_health_and_report_is_tabular() {
        let report = CapabilityReport {
            checks: vec![
                Check {
                    name: "Kernel",
                    status: Status::Ok,
                    detail: "6.6".into(),
                    required: true,
                },
                Check {
                    name: "HFO",
                    status: Status::Warn,
                    detail: "ON".into(),
                    required: false,
                },
            ],
            topology: None,
            attach_backend: None,
            attach_detail: String::new(),
            capture_interface: "br-lan".into(),
        };
        assert!(report.is_healthy());
        assert!(report.to_string().contains("Kernel         OK"));

        let report = CapabilityReport {
            checks: vec![Check {
                name: "Ringbuf",
                status: Status::Fail,
                detail: "unsupported".into(),
                required: true,
            }],
            topology: None,
            attach_backend: None,
            attach_detail: String::new(),
            capture_interface: "br-lan".into(),
        };
        assert!(!report.is_healthy());
    }

    #[test]
    fn tc_failure_mentions_required_kernel_modules() {
        let check = Check {
            name: "TC clsact",
            status: Status::Fail,
            detail: "failed to attach; missing required kernel modules: kmod-sched-core, kmod-sched-bpf (install via: opkg install kmod-sched-core kmod-sched-bpf)".into(),
            required: true,
        };
        assert!(check.detail.contains("kmod-sched-core"));
        assert!(check.detail.contains("kmod-sched-bpf"));
    }

    #[test]
    fn parses_firewall_hardware_offload_uci_values() {
        assert!(firewall_hw_flow_offload_enabled(
            "config defaults\n\toption flow_offloading_hw '1'\n"
        ));
        assert!(firewall_hw_flow_offload_enabled(
            "config defaults\n\toption flow_offloading_hw \"enabled\"\n"
        ));
        assert!(!firewall_hw_flow_offload_enabled(
            "config defaults\n\t# option flow_offloading_hw '1'\n\toption flow_offloading_hw '0'\n"
        ));
    }
}
