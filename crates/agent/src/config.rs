use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use clap::{Parser, Subcommand};
use http::Uri;
use serde::Deserialize;

pub const DEFAULT_INTERFACE: &str = "br-lan";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/netqmon/agent.toml";
pub const DEFAULT_CONTROLLER_URL: &str = "http://127.0.0.1:8090";
pub const DEFAULT_POLICY_STATE_PATH: &str = "/etc/netqmon/policy-state.json";
pub const DEFAULT_POLICY_DISABLED_PATH: &str = "/etc/netqmon/policies-disabled";
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_BATCH_INTERVAL_MS: u64 = 1_000;
pub const DEFAULT_MAX_FLOWS: u32 = 65_536;
pub const DEFAULT_TELEMETRY_RETRY_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Total time allowed for one telemetry upload before the batch is retried.
///
/// The batch is only acknowledged after the collector commits it, so this must
/// stay above the slowest expected ingest, including a busy gateway.
pub const DEFAULT_TELEMETRY_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_TCP_IDLE_TIMEOUT_SECONDS: u64 = 120;
pub const DEFAULT_UDP_IDLE_TIMEOUT_SECONDS: u64 = 30;
pub const DEFAULT_SAMPLE_ENABLED: bool = true;
pub const DEFAULT_SAMPLE_MAX_PACKETS_PER_DIRECTION: u8 = 4;
pub const DEFAULT_SAMPLE_MAX_BYTES_PER_PACKET: usize = 1024;
pub const DEFAULT_SAMPLE_MAX_BYTES_PER_FLOW: usize = 4096;
pub const DEFAULT_INTERFACE_COUNTER_SANITY_ENABLED: bool = true;
pub const DEFAULT_INTERFACE_COUNTER_MIN_BYTES: u64 = 64 * 1024;
pub const DEFAULT_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO: u64 = 4;
pub const DEFAULT_LOG_LEVEL: LogLevel = LogLevel::Info;
pub const DEFAULT_DIAGNOSTICS_ENABLED: bool = false;
pub const DEFAULT_TC_PRIORITY: u32 = 49_152;
pub const DEFAULT_TC_HANDLE: u32 = 0x4e51_4d01;
pub const MAX_INTERFACES: usize = 32;
pub(crate) const MIN_POLICY_CAPACITY_BPS: u64 = 64_000;
pub(crate) const MAX_POLICY_CAPACITY_BPS: u64 = netqmon_protocol::policy::MAX_SAFE_JSON_INTEGER;

#[derive(Debug, Parser)]
#[command(name = "netqmon-agent", version, about = "netqmon telemetry agent")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Read configuration from this TOML file.
    #[arg(long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,

    /// Override the configured capture interface.
    #[arg(short, long, value_name = "NAME", global = true)]
    pub interface: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Load eBPF and run the telemetry agent.
    #[default]
    Run,
    /// Probe kernel and network capabilities, print a report, and exit.
    Doctor,
    /// Inspect or manage locally enforced policies.
    Policies(PoliciesArgs),
    /// Inspect or manage agent runtime diagnostics.
    Diagnostics(DiagnosticsArgs),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::Args)]
pub struct DiagnosticsArgs {
    /// Action to perform: enable, disable, or reset.
    #[command(subcommand)]
    pub action: Option<DiagnosticsAction>,

    /// Output diagnostics in JSON format.
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Subcommand)]
pub enum DiagnosticsAction {
    /// Enable diagnostics collection at runtime and persist in config.
    Enable,
    /// Disable diagnostics collection at runtime and persist in config.
    Disable,
    /// Reset cumulative diagnostics counters.
    Reset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::Args)]
pub struct PoliciesArgs {
    #[command(subcommand)]
    pub action: PoliciesAction,
    /// Output policy status in JSON format.
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Subcommand)]
pub enum PoliciesAction {
    /// Show the last persisted policy revision and local capability state.
    Status,
    /// Disable and remove only NetQmon policy enforcement.
    Unlock,
    /// Reapply the last valid local policy snapshot.
    Resume,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentConfig {
    pub network_quality: crate::quality::config::NetworkQualityLocalConfig,
    pub interface: String,
    pub interfaces: Vec<String>,
    pub dhcp_lease_path: Option<PathBuf>,
    pub dhcp_lease_format: DhcpLeaseFormat,
    pub platform: PlatformConfig,
    pub controller_url: String,
    pub token: String,
    pub credential_path: PathBuf,
    pub policy_ws_url: Option<String>,
    pub policy_state_path: PathBuf,
    pub policy_disabled_path: PathBuf,
    /// Permit plain policy WebSockets only for loopback or RFC 1918/ULA IP addresses.
    pub allow_insecure_policy_ws: bool,
    pub policy_interface_capacity_bps: BTreeMap<String, u64>,
    /// Explicitly enable the client-total QoS backend when it is compiled in.
    pub policy_client_total_enabled: bool,
    /// Permit endpoint-wide application block leases across new connections.
    /// This can block unrelated applications sharing an IP address and port.
    pub policy_application_endpoint_cache_enabled: bool,
    pub policy_one_arm_return_path_verified: bool,
    pub poll_interval_ms: u64,
    pub batch_interval_ms: u64,
    pub max_flows: u32,
    pub telemetry_retry_buffer_bytes: usize,
    pub telemetry_timeout_ms: u64,
    pub tcp_idle_timeout_seconds: u64,
    pub udp_idle_timeout_seconds: u64,
    pub sample_enabled: bool,
    pub sample_max_packets_per_direction: u8,
    pub sample_max_bytes_per_packet: usize,
    pub sample_max_bytes_per_flow: usize,
    pub interface_counter_sanity_enabled: bool,
    pub interface_counter_min_bytes: u64,
    pub interface_counter_max_unaccounted_ratio: u64,
    pub log_level: LogLevel,
    pub diagnostics_enabled: bool,
    pub attach_backend: AttachBackend,
    pub attach_order: AttachOrder,
    pub topology_networks: Vec<ConfiguredNetwork>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpLeaseFormat {
    #[default]
    Auto,
    Dnsmasq,
    Isc,
    Kea,
    SystemdNetworkd,
}

impl std::fmt::Display for DhcpLeaseFormat {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Dnsmasq => "dnsmasq",
            Self::Isc => "isc",
            Self::Kea => "kea",
            Self::SystemdNetworkd => "systemd-networkd",
        })
    }
}

impl std::str::FromStr for DhcpLeaseFormat {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "dnsmasq" => Ok(Self::Dnsmasq),
            "isc" | "dhcpd" => Ok(Self::Isc),
            "kea" => Ok(Self::Kea),
            "systemd-networkd" | "systemd" => Ok(Self::SystemdNetworkd),
            _ => bail!(
                "dhcp_lease_format must be one of auto, dnsmasq, isc, kea, or systemd-networkd"
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NatOverride {
    #[default]
    Auto,
    Masquerade,
    Disabled,
}

impl std::str::FromStr for NatOverride {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "masquerade" | "nat" | "enabled" => Ok(Self::Masquerade),
            "disabled" | "none" | "off" => Ok(Self::Disabled),
            _ => bail!("platform.nat must be one of auto, masquerade, or disabled"),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlatformConfig {
    pub flow_offloading: Option<bool>,
    pub flow_offloading_hw: Option<bool>,
    #[serde(default)]
    pub nat: NatOverride,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AttachBackend {
    #[default]
    Auto,
    Tcx,
    Netlink,
}

impl std::fmt::Display for AttachBackend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Tcx => "tcx",
            Self::Netlink => "netlink",
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TcxOrder {
    First,
    Last,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachOrder {
    pub tc_priority: u32,
    pub tc_handle: u32,
    pub tcx_order: TcxOrder,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredNetwork {
    pub subnet: String,
    pub role: String,
    pub interface: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    #[cfg(test)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl std::str::FromStr for LogLevel {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => bail!("log_level must be one of error, warn, info, debug, or trace"),
        }
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            network_quality: Default::default(),
            interface: DEFAULT_INTERFACE.into(),
            interfaces: vec![DEFAULT_INTERFACE.into()],
            dhcp_lease_path: None,
            dhcp_lease_format: DhcpLeaseFormat::Auto,
            platform: PlatformConfig::default(),
            controller_url: DEFAULT_CONTROLLER_URL.into(),
            token: String::new(),
            credential_path: PathBuf::from(crate::transport::DEFAULT_CREDENTIAL_PATH),
            policy_ws_url: None,
            policy_state_path: PathBuf::from(DEFAULT_POLICY_STATE_PATH),
            policy_disabled_path: PathBuf::from(DEFAULT_POLICY_DISABLED_PATH),
            allow_insecure_policy_ws: true,
            policy_interface_capacity_bps: BTreeMap::new(),
            policy_client_total_enabled: false,
            policy_application_endpoint_cache_enabled: false,
            policy_one_arm_return_path_verified: true,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            batch_interval_ms: DEFAULT_BATCH_INTERVAL_MS,
            max_flows: DEFAULT_MAX_FLOWS,
            telemetry_retry_buffer_bytes: DEFAULT_TELEMETRY_RETRY_BUFFER_BYTES,
            telemetry_timeout_ms: DEFAULT_TELEMETRY_TIMEOUT_MS,
            tcp_idle_timeout_seconds: DEFAULT_TCP_IDLE_TIMEOUT_SECONDS,
            udp_idle_timeout_seconds: DEFAULT_UDP_IDLE_TIMEOUT_SECONDS,
            sample_enabled: DEFAULT_SAMPLE_ENABLED,
            sample_max_packets_per_direction: DEFAULT_SAMPLE_MAX_PACKETS_PER_DIRECTION,
            sample_max_bytes_per_packet: DEFAULT_SAMPLE_MAX_BYTES_PER_PACKET,
            sample_max_bytes_per_flow: DEFAULT_SAMPLE_MAX_BYTES_PER_FLOW,
            interface_counter_sanity_enabled: DEFAULT_INTERFACE_COUNTER_SANITY_ENABLED,
            interface_counter_min_bytes: DEFAULT_INTERFACE_COUNTER_MIN_BYTES,
            interface_counter_max_unaccounted_ratio:
                DEFAULT_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO,
            log_level: DEFAULT_LOG_LEVEL,
            diagnostics_enabled: DEFAULT_DIAGNOSTICS_ENABLED,
            attach_backend: AttachBackend::Auto,
            attach_order: AttachOrder {
                tc_priority: DEFAULT_TC_PRIORITY,
                tc_handle: DEFAULT_TC_HANDLE,
                tcx_order: TcxOrder::Last,
            },
            topology_networks: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialConfig {
    network_quality: Option<crate::quality::config::NetworkQualityLocalConfig>,
    sample: Option<PartialSampleConfig>,
    bpf: Option<PartialBpfConfig>,
    topology: Option<PartialTopologyConfig>,
    platform: Option<PartialPlatformConfig>,
    interface: Option<String>,
    interfaces: Option<Vec<String>>,
    dhcp_lease_path: Option<PathBuf>,
    dhcp_lease_format: Option<DhcpLeaseFormat>,
    controller_url: Option<String>,
    token: Option<String>,
    credential_path: Option<PathBuf>,
    policy_ws_url: Option<String>,
    policy_state_path: Option<PathBuf>,
    policy_disabled_path: Option<PathBuf>,
    allow_insecure_policy_ws: Option<bool>,
    policy_interface_capacity_bps: Option<BTreeMap<String, u64>>,
    policy_client_total_enabled: Option<bool>,
    policy_application_endpoint_cache_enabled: Option<bool>,
    policy_one_arm_return_path_verified: Option<bool>,
    poll_interval_ms: Option<u64>,
    batch_interval_ms: Option<u64>,
    max_flows: Option<u32>,
    telemetry_retry_buffer_bytes: Option<usize>,
    telemetry_timeout_ms: Option<u64>,
    tcp_idle_timeout_seconds: Option<u64>,
    udp_idle_timeout_seconds: Option<u64>,
    sample_enabled: Option<bool>,
    sample_max_packets_per_direction: Option<u8>,
    sample_max_bytes_per_packet: Option<usize>,
    sample_max_bytes_per_flow: Option<usize>,
    interface_counter_sanity_enabled: Option<bool>,
    interface_counter_min_bytes: Option<u64>,
    interface_counter_max_unaccounted_ratio: Option<u64>,
    log_level: Option<LogLevel>,
    diagnostics_enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialBpfConfig {
    backend: Option<AttachBackend>,
    tc_priority: Option<u32>,
    tc_handle: Option<u32>,
    tcx_order: Option<TcxOrder>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialPlatformConfig {
    flow_offloading: Option<bool>,
    flow_offloading_hw: Option<bool>,
    nat: Option<NatOverride>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialTopologyConfig {
    #[serde(default)]
    networks: Vec<ConfiguredNetwork>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialSampleConfig {
    enabled: Option<bool>,
    max_packets_per_direction: Option<u8>,
    max_bytes_per_packet: Option<usize>,
    max_bytes_per_flow: Option<usize>,
}

impl AgentConfig {
    pub fn load(cli: &Cli) -> Result<Self> {
        Self::load_with_env(cli, |name| env::var_os(name))
    }

    fn load_with_env(cli: &Cli, get_env: impl Fn(&str) -> Option<OsString>) -> Result<Self> {
        let config_path = cli
            .config
            .clone()
            .or_else(|| get_env("NETQMON_CONFIG").map(PathBuf::from));
        let mut config = Self::default();

        if let Some(path) = config_path {
            config.apply(read_toml(&path)?);
        }

        let env_interfaces = env_string(&get_env, "NETQMON_INTERFACES")?
            .map(|value| split_interfaces(&value))
            .transpose()?;
        let env_platform = PartialPlatformConfig {
            flow_offloading: env_bool(&get_env, "NETQMON_FLOW_OFFLOADING")?,
            flow_offloading_hw: env_bool(&get_env, "NETQMON_FLOW_OFFLOADING_HW")?,
            nat: env_string(&get_env, "NETQMON_NAT_STATUS")?
                .map(|value| value.parse())
                .transpose()?,
        };
        let has_env_platform = env_platform.flow_offloading.is_some()
            || env_platform.flow_offloading_hw.is_some()
            || env_platform.nat.is_some();
        config.network_quality.apply_env(&get_env)?;
        config.apply(PartialConfig {
            network_quality: None,
            sample: None,
            bpf: None,
            topology: None,
            platform: has_env_platform.then_some(env_platform),
            interface: if env_interfaces.is_none() {
                env_string(&get_env, "NETQMON_INTERFACE")?
            } else {
                None
            },
            interfaces: env_interfaces,
            dhcp_lease_path: env_string(&get_env, "NETQMON_DHCP_LEASE_PATH")?.map(PathBuf::from),
            dhcp_lease_format: env_string(&get_env, "NETQMON_DHCP_LEASE_FORMAT")?
                .map(|value| value.parse())
                .transpose()?,
            controller_url: env_string(&get_env, "NETQMON_CONTROLLER_URL")?,
            token: env_string(&get_env, "NETQMON_TOKEN")?,
            credential_path: env_string(&get_env, "NETQMON_CREDENTIALS_PATH")?.map(PathBuf::from),
            policy_ws_url: env_string(&get_env, "NETQMON_POLICY_WS_URL")?,
            policy_state_path: env_string(&get_env, "NETQMON_POLICY_STATE_PATH")?
                .map(PathBuf::from),
            policy_disabled_path: env_string(&get_env, "NETQMON_POLICY_DISABLED_PATH")?
                .map(PathBuf::from),
            allow_insecure_policy_ws: env_bool(&get_env, "NETQMON_ALLOW_INSECURE_POLICY_WS")?,
            policy_interface_capacity_bps: env_string(&get_env, "NETQMON_POLICY_INTERFACE_CAPACITY_BPS")?
                .map(|value| serde_json::from_str(&value).context("NETQMON_POLICY_INTERFACE_CAPACITY_BPS must be a JSON object of interface capacities"))
                .transpose()?,
            policy_client_total_enabled: env_bool(&get_env, "NETQMON_POLICY_CLIENT_TOTAL_ENABLED")?,
            policy_application_endpoint_cache_enabled: env_bool(
                &get_env,
                "NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED",
            )?,
            policy_one_arm_return_path_verified: None,
            poll_interval_ms: env_number(&get_env, "NETQMON_POLL_INTERVAL_MS")?,
            batch_interval_ms: env_number(&get_env, "NETQMON_BATCH_INTERVAL_MS")?,
            max_flows: env_number(&get_env, "NETQMON_MAX_FLOWS")?,
            telemetry_retry_buffer_bytes: env_number(
                &get_env,
                "NETQMON_TELEMETRY_RETRY_BUFFER_BYTES",
            )?,
            telemetry_timeout_ms: env_number(&get_env, "NETQMON_TELEMETRY_TIMEOUT_MS")?,
            tcp_idle_timeout_seconds: env_number(&get_env, "NETQMON_TCP_IDLE_TIMEOUT_SECONDS")?,
            udp_idle_timeout_seconds: env_number(&get_env, "NETQMON_UDP_IDLE_TIMEOUT_SECONDS")?,
            sample_enabled: env_bool(&get_env, "NETQMON_SAMPLE_ENABLED")?,
            sample_max_packets_per_direction: env_number(
                &get_env,
                "NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION",
            )?,
            sample_max_bytes_per_packet: env_number(
                &get_env,
                "NETQMON_SAMPLE_MAX_BYTES_PER_PACKET",
            )?,
            sample_max_bytes_per_flow: env_number(&get_env, "NETQMON_SAMPLE_MAX_BYTES_PER_FLOW")?,
            interface_counter_sanity_enabled: env_bool(
                &get_env,
                "NETQMON_INTERFACE_COUNTER_SANITY_ENABLED",
            )?,
            interface_counter_min_bytes: env_number(
                &get_env,
                "NETQMON_INTERFACE_COUNTER_MIN_BYTES",
            )?,
            interface_counter_max_unaccounted_ratio: env_number(
                &get_env,
                "NETQMON_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO",
            )?,
            log_level: env_string(&get_env, "NETQMON_LOG_LEVEL")?
                .map(|value| value.parse())
                .transpose()?,
            diagnostics_enabled: env_bool(&get_env, "NETQMON_DIAGNOSTICS_ENABLED")?,
        });

        if !cli.interface.is_empty() {
            config.set_interfaces(cli.interface.clone());
        }
        config.validate()?;
        Ok(config)
    }

    fn apply(&mut self, partial: PartialConfig) {
        if let Some(q) = partial.network_quality {
            self.network_quality = q;
        }
        if let Some(bpf) = partial.bpf {
            if let Some(value) = bpf.backend {
                self.attach_backend = value;
            }
            if let Some(value) = bpf.tc_priority {
                self.attach_order.tc_priority = value;
            }
            if let Some(value) = bpf.tc_handle {
                self.attach_order.tc_handle = value;
            }
            if let Some(value) = bpf.tcx_order {
                self.attach_order.tcx_order = value;
            }
        }
        if let Some(topology) = partial.topology {
            self.topology_networks = topology.networks;
        }
        if let Some(platform) = partial.platform {
            if let Some(value) = platform.flow_offloading {
                self.platform.flow_offloading = Some(value);
            }
            if let Some(value) = platform.flow_offloading_hw {
                self.platform.flow_offloading_hw = Some(value);
            }
            if let Some(value) = platform.nat {
                self.platform.nat = value;
            }
        }
        if let Some(value) = partial.dhcp_lease_path {
            self.dhcp_lease_path = Some(value);
        }
        if let Some(value) = partial.dhcp_lease_format {
            self.dhcp_lease_format = value;
        }
        if let Some(sample) = partial.sample {
            if let Some(value) = sample.enabled {
                self.sample_enabled = value;
            }
            if let Some(value) = sample.max_packets_per_direction {
                self.sample_max_packets_per_direction = value;
            }
            if let Some(value) = sample.max_bytes_per_packet {
                self.sample_max_bytes_per_packet = value;
            }
            if let Some(value) = sample.max_bytes_per_flow {
                self.sample_max_bytes_per_flow = value;
            }
        }
        if let Some(value) = partial.interface {
            self.set_interfaces(vec![value]);
        }
        if let Some(value) = partial.interfaces {
            self.set_interfaces(value);
        }
        if let Some(value) = partial.controller_url {
            self.controller_url = value;
        }
        if let Some(value) = partial.token {
            self.token = value;
        }
        if let Some(value) = partial.credential_path {
            self.credential_path = value;
        }
        if let Some(value) = partial.policy_ws_url {
            self.policy_ws_url = Some(value);
        }
        if let Some(value) = partial.policy_state_path {
            self.policy_state_path = value;
        }
        if let Some(value) = partial.policy_disabled_path {
            self.policy_disabled_path = value;
        }
        if let Some(value) = partial.allow_insecure_policy_ws {
            self.allow_insecure_policy_ws = value;
        }
        if let Some(value) = partial.policy_interface_capacity_bps {
            self.policy_interface_capacity_bps = value;
        }
        if let Some(value) = partial.policy_client_total_enabled {
            self.policy_client_total_enabled = value;
        }
        if let Some(value) = partial.policy_application_endpoint_cache_enabled {
            self.policy_application_endpoint_cache_enabled = value;
        }
        if let Some(value) = partial.policy_one_arm_return_path_verified {
            self.policy_one_arm_return_path_verified = value;
        }
        if let Some(value) = partial.poll_interval_ms {
            self.poll_interval_ms = value;
        }
        if let Some(value) = partial.batch_interval_ms {
            self.batch_interval_ms = value;
        }
        if let Some(value) = partial.max_flows {
            self.max_flows = value;
        }
        if let Some(value) = partial.telemetry_retry_buffer_bytes {
            self.telemetry_retry_buffer_bytes = value;
        }
        if let Some(value) = partial.telemetry_timeout_ms {
            self.telemetry_timeout_ms = value;
        }
        if let Some(value) = partial.tcp_idle_timeout_seconds {
            self.tcp_idle_timeout_seconds = value;
        }
        if let Some(value) = partial.udp_idle_timeout_seconds {
            self.udp_idle_timeout_seconds = value;
        }
        if let Some(value) = partial.sample_enabled {
            self.sample_enabled = value;
        }
        if let Some(value) = partial.sample_max_packets_per_direction {
            self.sample_max_packets_per_direction = value;
        }
        if let Some(value) = partial.sample_max_bytes_per_packet {
            self.sample_max_bytes_per_packet = value;
        }
        if let Some(value) = partial.sample_max_bytes_per_flow {
            self.sample_max_bytes_per_flow = value;
        }
        if let Some(value) = partial.interface_counter_sanity_enabled {
            self.interface_counter_sanity_enabled = value;
        }
        if let Some(value) = partial.interface_counter_min_bytes {
            self.interface_counter_min_bytes = value;
        }
        if let Some(value) = partial.interface_counter_max_unaccounted_ratio {
            self.interface_counter_max_unaccounted_ratio = value;
        }
        if let Some(value) = partial.log_level {
            self.log_level = value;
        }
        if let Some(value) = partial.diagnostics_enabled {
            self.diagnostics_enabled = value;
        }
    }

    fn validate(&self) -> Result<()> {
        self.network_quality.validate()?;
        for (interface, capacity) in &self.policy_interface_capacity_bps {
            if interface.is_empty()
                || interface.len() > 15
                || interface.bytes().any(|byte| byte == 0 || byte == b'/')
                || !(MIN_POLICY_CAPACITY_BPS..=MAX_POLICY_CAPACITY_BPS).contains(capacity)
            {
                bail!(
                    "policy_interface_capacity_bps requires valid interface names and capacities between {MIN_POLICY_CAPACITY_BPS} and {MAX_POLICY_CAPACITY_BPS} bps"
                );
            }
        }
        if self.interfaces.is_empty() || self.interfaces.len() > MAX_INTERFACES {
            bail!("interfaces must contain between 1 and {MAX_INTERFACES} entries");
        }
        if self.interface != self.interfaces[0] {
            bail!("primary interface must be the first interfaces entry");
        }
        let mut unique = std::collections::HashSet::new();
        for interface in &self.interfaces {
            if interface.is_empty() || interface.len() > 15 {
                bail!("interface must contain between 1 and 15 bytes");
            }
            if interface.bytes().any(|byte| byte == 0 || byte == b'/') {
                bail!("interface contains an invalid character");
            }
            if !unique.insert(interface) {
                bail!("interfaces must not contain duplicates");
            }
        }

        let uri = self
            .controller_url
            .parse::<Uri>()
            .context("controller_url is not a valid URI")?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
            bail!("controller_url must be an absolute HTTP or HTTPS URL");
        }
        if let Some(policy_url) = &self.policy_ws_url {
            let policy_uri = policy_url
                .parse::<Uri>()
                .context("policy_ws_url is not a valid URI")?;
            if !matches!(policy_uri.scheme_str(), Some("ws" | "wss"))
                || policy_uri.authority().is_none()
            {
                bail!("policy_ws_url must be an absolute ws or wss URL");
            }
            if policy_uri.scheme_str() == Some("ws")
                && (!self.allow_insecure_policy_ws
                    || !policy_uri
                        .authority()
                        .is_some_and(|authority| is_intranet_host(authority.host())))
            {
                bail!(
                    "ws:// policy transport requires NETQMON_ALLOW_INSECURE_POLICY_WS=1 and a loopback, RFC 1918 IPv4, or ULA IPv6 host"
                );
            }
        }
        if self.token.chars().any(char::is_control) {
            bail!("token must not contain control characters");
        }
        if self.poll_interval_ms == 0 {
            bail!("poll_interval_ms must be greater than zero");
        }
        if self.batch_interval_ms == 0 {
            bail!("batch_interval_ms must be greater than zero");
        }
        if self.max_flows == 0 {
            bail!("max_flows must be greater than zero");
        }
        if self.telemetry_retry_buffer_bytes == 0 {
            bail!("telemetry_retry_buffer_bytes must be greater than zero");
        }
        if self.telemetry_timeout_ms == 0 {
            bail!("telemetry_timeout_ms must be greater than zero");
        }
        if self.tcp_idle_timeout_seconds == 0 {
            bail!("tcp_idle_timeout_seconds must be greater than zero");
        }
        if self.udp_idle_timeout_seconds == 0 {
            bail!("udp_idle_timeout_seconds must be greater than zero");
        }
        if self.sample_max_packets_per_direction == 0 || self.sample_max_packets_per_direction > 32
        {
            bail!("sample_max_packets_per_direction must be between 1 and 32");
        }
        if self.sample_max_bytes_per_packet == 0 || self.sample_max_bytes_per_packet > 4096 {
            bail!("sample_max_bytes_per_packet must be between 1 and 4096");
        }
        if self.sample_max_bytes_per_flow == 0 || self.sample_max_bytes_per_flow > 65536 {
            bail!("sample_max_bytes_per_flow must be between 1 and 65536");
        }
        if self.interface_counter_min_bytes == 0 {
            bail!("interface_counter_min_bytes must be greater than zero");
        }
        if self.interface_counter_max_unaccounted_ratio == 0 {
            bail!("interface_counter_max_unaccounted_ratio must be greater than zero");
        }
        if self.attach_order.tc_priority == 0 || self.attach_order.tc_priority > u16::MAX.into() {
            bail!("bpf.tc_priority must be between 1 and 65535");
        }
        if self.attach_order.tc_handle == 0 {
            bail!("bpf.tc_handle must be greater than zero");
        }
        for network in &self.topology_networks {
            if network.subnet.trim().is_empty() {
                bail!("topology network subnet must not be empty");
            }
            if !matches!(
                network.role.as_str(),
                "lan" | "routed_lan" | "tunnel" | "wan" | "ignore" | "unknown"
            ) {
                bail!(
                    "topology network role must be lan, routed_lan, tunnel, wan, ignore, or unknown"
                );
            }
            if network.role == "ignore" {
                crate::topology::NetworkPrefix::parse_canonical(&network.subnet)
                    .map_err(anyhow::Error::msg)?;
            }
        }
        Ok(())
    }

    pub fn effective_policy_ws_url(&self) -> Result<Option<String>> {
        if let Some(url) = &self.policy_ws_url {
            return Ok(Some(url.clone()));
        }
        let controller = self.controller_url.parse::<Uri>()?;
        let scheme = match controller.scheme_str() {
            Some("http") => "ws",
            Some("https") => "wss",
            _ => bail!("controller_url must use http or https"),
        };
        let authority = controller
            .authority()
            .context("controller_url has no authority")?;
        if scheme == "ws" && (!self.allow_insecure_policy_ws || !is_intranet_host(authority.host()))
        {
            return Ok(None);
        }
        Ok(Some(format!(
            "{scheme}://{authority}/v1/agent/policies/stream"
        )))
    }

    fn set_interfaces(&mut self, interfaces: Vec<String>) {
        if let Some(primary) = interfaces.first() {
            self.interface.clone_from(primary);
        }
        self.interfaces = interfaces;
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || parse_host_ip(host).is_some_and(|address| address.is_loopback())
}

fn is_intranet_host(host: &str) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    match parse_host_ip(host) {
        Some(std::net::IpAddr::V4(address)) => address.is_private(),
        Some(std::net::IpAddr::V6(address)) => (address.segments()[0] & 0xfe00) == 0xfc00,
        None => false,
    }
}

fn parse_host_ip(host: &str) -> Option<std::net::IpAddr> {
    let address = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    address.parse().ok()
}

fn split_interfaces(value: &str) -> Result<Vec<String>> {
    let interfaces = value
        .split(',')
        .map(str::trim)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if interfaces.iter().any(String::is_empty) {
        bail!("NETQMON_INTERFACES must be a comma-separated list of interface names");
    }
    Ok(interfaces)
}

fn read_toml(path: &Path) -> Result<PartialConfig> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("failed to read config file {}", path.display()))?;
    toml::from_str(&contents)
        .with_context(|| format!("failed to parse config file {}", path.display()))
}

pub(crate) fn env_string(
    get_env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
) -> Result<Option<String>> {
    get_env(name)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{name} must be valid UTF-8"))
        })
        .transpose()
}

pub(crate) fn env_number<T>(
    get_env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
) -> Result<Option<T>>
where
    T: std::str::FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    env_string(get_env, name)?
        .map(|value| {
            value
                .parse::<T>()
                .with_context(|| format!("{name} must be a positive integer"))
        })
        .transpose()
}

pub(crate) fn env_bool(
    get_env: &impl Fn(&str) -> Option<OsString>,
    name: &str,
) -> Result<Option<bool>> {
    env_string(get_env, name)?
        .map(|value| match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => value
                .parse::<bool>()
                .with_context(|| format!("{name} must be true or false, or 1 or 0")),
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::{
        AgentConfig, Cli, DEFAULT_BATCH_INTERVAL_MS, DEFAULT_CONTROLLER_URL, DEFAULT_INTERFACE,
        DEFAULT_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO, DEFAULT_INTERFACE_COUNTER_MIN_BYTES,
        DEFAULT_LOG_LEVEL, DEFAULT_MAX_FLOWS, DEFAULT_POLL_INTERVAL_MS,
        DEFAULT_TCP_IDLE_TIMEOUT_SECONDS, DEFAULT_TELEMETRY_TIMEOUT_MS,
        DEFAULT_UDP_IDLE_TIMEOUT_SECONDS, LogLevel,
    };
    use clap::{CommandFactory as _, Parser as _};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs;

    #[test]
    fn client_total_backend_requires_an_explicit_configuration() {
        assert!(
            !AgentConfig::load_with_env(&cli(&[]), |_| None)
                .unwrap()
                .policy_client_total_enabled
        );
        let enabled = AgentConfig::load_with_env(&cli(&[]), |key| {
            (key == "NETQMON_POLICY_CLIENT_TOTAL_ENABLED").then(|| OsString::from("1"))
        })
        .unwrap();
        assert!(enabled.policy_client_total_enabled);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "policy_client_total_enabled = true\n").unwrap();
        let from_file =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap();
        assert!(from_file.policy_client_total_enabled);
        let overridden =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |key| {
                (key == "NETQMON_POLICY_CLIENT_TOTAL_ENABLED").then(|| OsString::from("false"))
            })
            .unwrap();
        assert!(!overridden.policy_client_total_enabled);
        assert!(
            AgentConfig::load_with_env(&cli(&[]), |key| {
                (key == "NETQMON_POLICY_CLIENT_TOTAL_ENABLED").then(|| OsString::from("invalid"))
            })
            .is_err()
        );
    }

    #[test]
    fn application_endpoint_cache_requires_explicit_opt_in() {
        assert!(
            !AgentConfig::load_with_env(&cli(&[]), |_| None)
                .unwrap()
                .policy_application_endpoint_cache_enabled
        );
        let enabled = AgentConfig::load_with_env(&cli(&[]), |key| {
            (key == "NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED")
                .then(|| OsString::from("1"))
        })
        .unwrap();
        assert!(enabled.policy_application_endpoint_cache_enabled);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "policy_application_endpoint_cache_enabled = true\n").unwrap();
        assert!(
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap()
                .policy_application_endpoint_cache_enabled
        );
        assert!(
            !AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |key| {
                (key == "NETQMON_POLICY_APPLICATION_ENDPOINT_CACHE_ENABLED")
                    .then(|| OsString::from("0"))
            })
            .unwrap()
            .policy_application_endpoint_cache_enabled
        );
    }

    #[test]
    fn nested_sample_config_and_hard_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "[sample]\nenabled = false\nmax_bytes_per_flow = 4096\nmax_packets_per_direction = 4\nmax_bytes_per_packet = 1024\n").unwrap();
        let config =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap();
        assert!(!config.sample_enabled);
        assert_eq!(config.sample_max_bytes_per_flow, 4096);
        for (name, value) in [
            ("NETQMON_SAMPLE_MAX_BYTES_PER_FLOW", "65537"),
            ("NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION", "33"),
            ("NETQMON_SAMPLE_MAX_BYTES_PER_PACKET", "4097"),
        ] {
            assert!(
                AgentConfig::load_with_env(&cli(&[]), |key| (key == name)
                    .then(|| OsString::from(value)))
                .is_err()
            );
        }
    }

    #[test]
    fn reads_attach_backend_order_and_explicit_networks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(
            &path,
            r#"
[bpf]
backend = "netlink"
tc_priority = 32000
tc_handle = 1312902401
tcx_order = "first"

[[topology.networks]]
subnet = "192.168.10.0/24"
role = "routed_lan"

[[topology.networks]]
subnet = "10.10.10.0/24"
role = "tunnel"
interface = "tun0"

[[topology.networks]]
subnet = "192.168.216.0/24"
role = "ignore"
"#,
        )
        .unwrap();
        let config =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap();
        assert_eq!(config.attach_backend, super::AttachBackend::Netlink);
        assert_eq!(config.attach_order.tc_priority, 32_000);
        assert_eq!(config.attach_order.tcx_order, super::TcxOrder::First);
        assert_eq!(config.topology_networks.len(), 3);
        assert_eq!(
            config.topology_networks[1].interface.as_deref(),
            Some("tun0")
        );
        assert_eq!(config.topology_networks[2].role, "ignore");
    }

    #[test]
    fn rejects_ignore_cidrs_with_host_bits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        let cli = cli(&["--config", path.to_str().unwrap()]);
        for (supplied, network, host) in [
            ("192.168.3.200/24", "192.168.3.0/24", "192.168.3.200/32"),
            ("fd00::10/64", "fd00::/64", "fd00::10/128"),
        ] {
            fs::write(
                &path,
                format!("[[topology.networks]]\nsubnet = \"{supplied}\"\nrole = \"ignore\"\n"),
            )
            .unwrap();
            let error = AgentConfig::load_with_env(&cli, |_| None)
                .unwrap_err()
                .to_string();
            assert!(error.contains("host bits set"), "{error}");
            assert!(error.contains(network), "{error}");
            assert!(error.contains(host), "{error}");

            fs::write(
                &path,
                format!("[[topology.networks]]\nsubnet = \"{host}\"\nrole = \"ignore\"\n"),
            )
            .unwrap();
            assert!(AgentConfig::load_with_env(&cli, |_| None).is_ok());
        }
    }

    #[test]
    fn provides_documented_defaults() {
        let config = AgentConfig::load_with_env(&cli(&[]), |_| None).unwrap();
        assert_eq!(config.interface, DEFAULT_INTERFACE);
        assert!(config.policy_interface_capacity_bps.is_empty());
        assert!(config.policy_one_arm_return_path_verified);
        assert_eq!(config.interfaces, [DEFAULT_INTERFACE]);
        assert_eq!(config.controller_url, DEFAULT_CONTROLLER_URL);
        assert_eq!(config.poll_interval_ms, DEFAULT_POLL_INTERVAL_MS);
        assert_eq!(config.batch_interval_ms, DEFAULT_BATCH_INTERVAL_MS);
        assert_eq!(config.max_flows, DEFAULT_MAX_FLOWS);
        assert_eq!(config.telemetry_timeout_ms, DEFAULT_TELEMETRY_TIMEOUT_MS);
        assert_eq!(
            config.tcp_idle_timeout_seconds,
            DEFAULT_TCP_IDLE_TIMEOUT_SECONDS
        );
        assert_eq!(
            config.udp_idle_timeout_seconds,
            DEFAULT_UDP_IDLE_TIMEOUT_SECONDS
        );
        assert!(config.interface_counter_sanity_enabled);
        assert_eq!(
            config.interface_counter_min_bytes,
            DEFAULT_INTERFACE_COUNTER_MIN_BYTES
        );
        assert_eq!(
            config.interface_counter_max_unaccounted_ratio,
            DEFAULT_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO
        );
        assert_eq!(config.log_level, DEFAULT_LOG_LEVEL);
        assert!(config.allow_insecure_policy_ws);
        assert!(config.token.is_empty());
    }

    #[test]
    fn policy_capacity_merges_and_validates_with_explicit_return_path_override() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.toml");
        fs::write(&path, "policy_one_arm_return_path_verified = false\n[policy_interface_capacity_bps]\neth1 = 100000000\n").unwrap();
        let config = AgentConfig::load_with_env(
            &cli(&["--config", path.to_str().unwrap()]),
            |key| match key {
                "NETQMON_POLICY_INTERFACE_CAPACITY_BPS" => Some(r#"{"eth1":50000000}"#.into()),
                _ => None,
            },
        )
        .unwrap();
        assert!(!config.policy_one_arm_return_path_verified);
        assert_eq!(config.policy_interface_capacity_bps["eth1"], 50_000_000);
        for value in [
            r#"{"eth1":0}"#,
            r#"{"eth1":9007199254740992}"#,
            r#"{"../bad":100000}"#,
            "[]",
            "bad",
        ] {
            assert!(
                AgentConfig::load_with_env(&cli(&[]), |key| (key
                    == "NETQMON_POLICY_INTERFACE_CAPACITY_BPS")
                    .then(|| value.into()))
                .is_err()
            );
        }
        for rate in [2_500_000_000_u64, 10_000_000_000] {
            let value = format!(r#"{{"eth1":{rate}}}"#);
            let config = AgentConfig::load_with_env(&cli(&[]), |key| {
                (key == "NETQMON_POLICY_INTERFACE_CAPACITY_BPS").then(|| value.clone().into())
            })
            .unwrap();
            assert_eq!(config.policy_interface_capacity_bps["eth1"], rate);
        }
    }

    #[test]
    fn ignores_removed_one_arm_return_path_environment_variable() {
        let expected = AgentConfig::load_with_env(&cli(&[]), |_| None).unwrap();
        for value in ["false", "true", "invalid"] {
            let config = AgentConfig::load_with_env(&cli(&[]), |key| {
                (key == "NETQMON_POLICY_ONE_ARM_RETURN_PATH_VERIFIED").then(|| value.into())
            })
            .unwrap();
            assert_eq!(config, expected);
        }
    }

    #[test]
    fn cli_version_comes_from_the_workspace_package_version() {
        assert_eq!(
            Cli::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn merges_toml_environment_and_cli_in_priority_order() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.toml");
        fs::write(
            &path,
            r#"
interface = "from-file"
controller_url = "http://192.0.2.10:8090"
token = "file-token"
poll_interval_ms = 2000
batch_interval_ms = 3000
telemetry_timeout_ms = 20000
max_flows = 1234
tcp_idle_timeout_seconds = 150
udp_idle_timeout_seconds = 45
interface_counter_sanity_enabled = true
interface_counter_min_bytes = 131072
interface_counter_max_unaccounted_ratio = 5
log_level = "debug"
"#,
        )
        .unwrap();
        let variables = HashMap::from([
            ("NETQMON_INTERFACE", "from-env"),
            ("NETQMON_TOKEN", "env-token"),
            ("NETQMON_POLL_INTERVAL_MS", "4000"),
            ("NETQMON_TELEMETRY_TIMEOUT_MS", "45000"),
            ("NETQMON_UDP_IDLE_TIMEOUT_SECONDS", "50"),
            ("NETQMON_INTERFACE_COUNTER_MIN_BYTES", "262144"),
            ("NETQMON_LOG_LEVEL", "warn"),
        ]);
        let arguments = [
            "netqmon-agent",
            "--config",
            path.to_str().unwrap(),
            "--interface",
            "from-cli",
        ];

        let config = AgentConfig::load_with_env(&cli(&arguments[1..]), |name| {
            variables.get(name).map(OsString::from)
        })
        .unwrap();

        assert_eq!(config.interface, "from-cli");
        assert_eq!(config.interfaces, ["from-cli"]);
        assert_eq!(config.token, "env-token");
        assert_eq!(config.poll_interval_ms, 4000);
        assert_eq!(config.batch_interval_ms, 3000);
        assert_eq!(config.telemetry_timeout_ms, 45_000);
        assert_eq!(config.max_flows, 1234);
        assert_eq!(config.tcp_idle_timeout_seconds, 150);
        assert_eq!(config.udp_idle_timeout_seconds, 50);
        assert!(config.interface_counter_sanity_enabled);
        assert_eq!(config.interface_counter_min_bytes, 262_144);
        assert_eq!(config.interface_counter_max_unaccounted_ratio, 5);
        assert_eq!(config.log_level, LogLevel::Warn);
    }

    #[test]
    fn ordered_interfaces_support_file_env_and_repeated_cli_overrides() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.toml");
        fs::write(
            &path,
            "interface = \"legacy0\"\ninterfaces = [\"lan0\", \"tun0\"]\n",
        )
        .unwrap();
        let file =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap();
        assert_eq!(file.interfaces, ["lan0", "tun0"]);
        assert_eq!(file.interface, "lan0");

        let env = AgentConfig::load_with_env(&cli(&[]), |name| {
            (name == "NETQMON_INTERFACES").then(|| OsString::from("br-lan, tun0"))
        })
        .unwrap();
        assert_eq!(env.interfaces, ["br-lan", "tun0"]);

        let cli = AgentConfig::load_with_env(
            &cli(&["--interface", "eth1", "--interface", "wg0"]),
            |_| None,
        )
        .unwrap();
        assert_eq!(cli.interfaces, ["eth1", "wg0"]);
    }

    #[test]
    fn rejects_empty_duplicate_or_excessive_interfaces() {
        for value in ["", "eth1,eth1"] {
            let result = AgentConfig::load_with_env(&cli(&[]), |name| {
                (name == "NETQMON_INTERFACES").then(|| OsString::from(value))
            });
            assert!(result.is_err(), "{value:?}");
        }
        let too_many = (0..33)
            .map(|index| format!("i{index}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            AgentConfig::load_with_env(&cli(&[]), |name| {
                (name == "NETQMON_INTERFACES").then(|| OsString::from(&too_many))
            })
            .is_err()
        );
    }

    #[test]
    fn accepts_openwrt_boolean_environment_values() {
        for (raw, expected) in [("1", true), ("0", false), ("true", true), ("false", false)] {
            let variables = HashMap::from([("NETQMON_SAMPLE_ENABLED", raw)]);
            let config = AgentConfig::load_with_env(&cli(&[]), |name| {
                variables.get(name).map(OsString::from)
            })
            .unwrap();
            assert_eq!(config.sample_enabled, expected, "{raw}");
        }
    }

    #[test]
    fn reads_sample_budget_environment_values() {
        let variables = HashMap::from([
            ("NETQMON_SAMPLE_MAX_PACKETS_PER_DIRECTION", "2"),
            ("NETQMON_SAMPLE_MAX_BYTES_PER_PACKET", "64"),
            ("NETQMON_SAMPLE_MAX_BYTES_PER_FLOW", "96"),
        ]);

        let config =
            AgentConfig::load_with_env(&cli(&[]), |name| variables.get(name).map(OsString::from))
                .unwrap();

        assert_eq!(config.sample_max_packets_per_direction, 2);
        assert_eq!(config.sample_max_bytes_per_packet, 64);
        assert_eq!(config.sample_max_bytes_per_flow, 96);
    }

    #[test]
    fn reads_interface_counter_sanity_environment_values() {
        let variables = HashMap::from([
            ("NETQMON_INTERFACE_COUNTER_SANITY_ENABLED", "0"),
            ("NETQMON_INTERFACE_COUNTER_MIN_BYTES", "4096"),
            ("NETQMON_INTERFACE_COUNTER_MAX_UNACCOUNTED_RATIO", "3"),
        ]);

        let config =
            AgentConfig::load_with_env(&cli(&[]), |name| variables.get(name).map(OsString::from))
                .unwrap();

        assert!(!config.interface_counter_sanity_enabled);
        assert_eq!(config.interface_counter_min_bytes, 4096);
        assert_eq!(config.interface_counter_max_unaccounted_ratio, 3);
    }

    #[test]
    fn reads_log_level_environment_values() {
        let variables = HashMap::from([("NETQMON_LOG_LEVEL", "debug")]);

        let config =
            AgentConfig::load_with_env(&cli(&[]), |name| variables.get(name).map(OsString::from))
                .unwrap();

        assert_eq!(config.log_level, LogLevel::Debug);
        assert_eq!(config.log_level.as_str(), "debug");
    }

    #[test]
    fn rejects_invalid_values_and_unknown_toml_fields() {
        let variables = HashMap::from([("NETQMON_POLL_INTERVAL_MS", "0")]);
        let error =
            AgentConfig::load_with_env(&cli(&[]), |name| variables.get(name).map(OsString::from))
                .unwrap_err();
        assert!(error.to_string().contains("poll_interval_ms"));

        let variables = HashMap::from([("NETQMON_LOG_LEVEL", "verbose")]);
        let error =
            AgentConfig::load_with_env(&cli(&[]), |name| variables.get(name).map(OsString::from))
                .unwrap_err();
        assert!(error.to_string().contains("log_level"));

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("invalid.toml");
        fs::write(&path, "unexpected = true\n").unwrap();
        let error =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap_err();
        assert!(error.to_string().contains("failed to parse config file"));
    }

    #[test]
    fn clap_reports_invalid_cli_arguments() {
        let error = Cli::try_parse_from(["netqmon-agent", "--unknown"]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn parses_platform_and_dhcp_overrides_from_toml_and_env() {
        use super::{DhcpLeaseFormat, NatOverride};
        use std::path::PathBuf;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.toml");
        fs::write(
            &path,
            r#"
interfaces = ["br0", "eth1"]
dhcp_lease_path = "/var/lib/misc/dnsmasq.leases"
dhcp_lease_format = "dnsmasq"

[platform]
flow_offloading = false
flow_offloading_hw = false
nat = "masquerade"
"#,
        )
        .unwrap();

        let config =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |_| None)
                .unwrap();
        assert_eq!(config.interfaces, ["br0", "eth1"]);
        assert_eq!(
            config.credential_path,
            PathBuf::from(crate::transport::DEFAULT_CREDENTIAL_PATH)
        );
        assert_eq!(
            config.dhcp_lease_path,
            Some(PathBuf::from("/var/lib/misc/dnsmasq.leases"))
        );
        assert_eq!(config.dhcp_lease_format, DhcpLeaseFormat::Dnsmasq);
        assert_eq!(config.platform.flow_offloading, Some(false));
        assert_eq!(config.platform.flow_offloading_hw, Some(false));
        assert_eq!(config.platform.nat, NatOverride::Masquerade);

        let variables = HashMap::from([
            ("NETQMON_DHCP_LEASE_FORMAT", "kea"),
            ("NETQMON_FLOW_OFFLOADING", "true"),
            ("NETQMON_NAT_STATUS", "disabled"),
            (
                "NETQMON_CREDENTIALS_PATH",
                "/var/lib/netqmon/credentials.toml",
            ),
        ]);
        let overridden =
            AgentConfig::load_with_env(&cli(&["--config", path.to_str().unwrap()]), |name| {
                variables.get(name).map(OsString::from)
            })
            .unwrap();
        assert_eq!(overridden.dhcp_lease_format, DhcpLeaseFormat::Kea);
        assert_eq!(overridden.platform.flow_offloading, Some(true));
        assert_eq!(overridden.platform.nat, NatOverride::Disabled);
        assert_eq!(
            overridden.credential_path,
            PathBuf::from("/var/lib/netqmon/credentials.toml")
        );
    }

    fn cli(arguments: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("netqmon-agent").chain(arguments.iter().copied()))
            .unwrap()
    }
}
