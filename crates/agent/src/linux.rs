use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::fs;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use portable_atomic::AtomicU64;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libbpf_rs::skel::SkelBuilder as _;
use libbpf_rs::{ErrorKind, MapCore, MapFlags, MapHandle, MapType, RingBufferBuilder};
use netqmon_protocol::PROTOCOL_VERSION;
use netqmon_protocol::v1::{
    AgentHealth, CounterSanityStatus, FlowLifecycle as WireFlowLifecycle, OffloadStatus,
    TelemetryBatch, TopologySegment as WireTopologySegment, TopologySummary,
};
use nix::net::if_::if_nametoindex;
use signal_hook::consts::{SIGINT, SIGTERM};

use crate::asymmetry::{
    ASYMMETRIC_ROUTING_WARNING, AsymmetryDetector, AsymmetryTransition, apply_warning_transition,
};
use crate::bpf::FlowSkelBuilder;
use crate::config::{AgentConfig, AttachOrder, LogLevel, TcxOrder};
use crate::conntrack::{ConntrackContext, ConntrackStats, SharedConntrack};
use crate::device::DeviceObservationCache;
use crate::dhcp::{DhcpLeaseSource, discover_lease_source, parse_packet, read_leases_with_format};
use crate::dhcp_event::DhcpEvent;
use crate::discovery;
use crate::dns_event::{DNS_MAX_PAYLOAD_LENGTH, DnsEvent};
use crate::dns_observation::observations;
use crate::dns_parser::parse_response;
use crate::flow::{FlowCounters, FlowKey, FlowRuntime};
use crate::lifecycle::{FlowLifecycleEvent, FlowState};
use crate::normalization::{NormalizedFlow, normalize_with_resolution};
use crate::policy::flow_alias::{FlowAliasError, PolicyFlowAliasCache};
use crate::sample;
use crate::telemetry;
use crate::topology::TopologyContext;
use crate::transport::{self, SampleQueue, TelemetryQueue};

#[allow(unsafe_code)]
mod bpf_token;
mod capabilities;
mod map_options;
pub(crate) mod neighbor;
pub(crate) mod network;
#[cfg(feature = "qos-client-path-probe")]
mod qos_path_probe;
#[cfg(feature = "qos-compatibility-poc")]
mod qos_poc;
#[cfg(feature = "qos-client-priority")]
mod qos_priority_maps;
#[cfg(feature = "qos-client-priority")]
pub(crate) mod qos_priority_runtime;
mod tc;

const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(100);
const NEIGHBOR_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
const DHCP_LEASE_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const SAMPLE_CONNTRACK_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const SAMPLE_BUDGET_GC_INTERVAL: Duration = Duration::from_secs(30);
const SAMPLE_BUDGET_GC_MAX_ENTRIES: usize = 2048;
const PENDING_SAMPLE_EVENT_CAPACITY: usize = 512;
const SAMPLE_EVENT_HEADER_SIZE: usize = 80;
const SAMPLE_COUNTER_SAMPLED_FLOWS: u32 = 0;
const SAMPLE_COUNTER_SAMPLED_BYTES: u32 = 1;
const SAMPLE_COUNTER_SAMPLE_DROPS: u32 = 2;
const SAMPLE_COUNTER_DROPPED_SAMPLE_BYTES: u32 = 3;
const SAMPLE_COUNTER_SUBMITTED_EVENTS: u32 = 4;
const SAMPLE_EVENT_MAX_PAYLOAD_SIZE: usize = 4096;
const OBSERVED_IFINDEX_NORMAL: u8 = 1;
const OBSERVED_IFINDEX_BRIDGE_MASTER: u8 = 2;

struct PendingSampleEvents {
    events: Mutex<VecDeque<Vec<u8>>>,
    dropped: AtomicU64,
    dropped_bytes: AtomicU64,
    capacity: usize,
}

impl PendingSampleEvents {
    fn new(capacity: usize) -> Self {
        Self {
            events: Mutex::new(VecDeque::with_capacity(capacity)),
            dropped: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            capacity,
        }
    }

    fn push(&self, bytes: &[u8]) {
        let Ok(mut events) = self.events.lock() else {
            self.record_drop(bytes);
            return;
        };
        if events.len() >= self.capacity {
            self.record_drop(bytes);
            return;
        }
        let captured_length = usize::try_from(sample_event_captured_length(bytes))
            .unwrap_or(SAMPLE_EVENT_MAX_PAYLOAD_SIZE)
            .min(SAMPLE_EVENT_MAX_PAYLOAD_SIZE);
        let owned_length = SAMPLE_EVENT_HEADER_SIZE
            .saturating_add(captured_length)
            .min(bytes.len());
        events.push_back(bytes[..owned_length].to_vec());
    }

    fn drain(&self) -> VecDeque<Vec<u8>> {
        self.events
            .lock()
            .map(|mut events| std::mem::take(&mut *events))
            .unwrap_or_default()
    }

    fn defer(&self, deferred: &mut VecDeque<Vec<u8>>, bytes: Vec<u8>) {
        if deferred.len() >= self.capacity {
            self.record_drop(&bytes);
        } else {
            deferred.push_back(bytes);
        }
    }

    fn record_drop(&self, bytes: &[u8]) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        self.dropped_bytes
            .fetch_add(sample_event_captured_length(bytes), Ordering::Relaxed);
    }

    fn drops(&self) -> (u64, u64) {
        (
            self.dropped.load(Ordering::Relaxed),
            self.dropped_bytes.load(Ordering::Relaxed),
        )
    }
}

pub(super) fn doctor(config: &AgentConfig) -> bool {
    let report = capabilities::probe(config);
    print!("{report}");
    print!("{}", crate::policy::doctor_text(config));
    crate::quality::scheduler::doctor(&config.network_quality);
    report.is_healthy()
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AgentError {
    MissingInterface(String),
    PermissionDenied(String),
    BpfUnavailable(String),
    TcUnavailable(String),
    MapCreationFailed(String),
    Runtime(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (category, detail) = match self {
            Self::MissingInterface(detail) => ("missing interface", detail),
            Self::PermissionDenied(detail) => ("permission denied", detail),
            Self::BpfUnavailable(detail) => ("BPF unavailable", detail),
            Self::TcUnavailable(detail) => ("TC unavailable", detail),
            Self::MapCreationFailed(detail) => ("map creation failed", detail),
            Self::Runtime(detail) => ("runtime error", detail),
        };
        write!(formatter, "{category}: {detail}")
    }
}

impl Error for AgentError {}

fn open_dataplane<'a>(
    object: &'a mut MaybeUninit<libbpf_rs::OpenObject>,
    config: &AgentConfig,
    enabled: bool,
) -> Result<crate::bpf::FlowSkel<'a>, AgentError> {
    let builder = FlowSkelBuilder::default();

    let mut open_skeleton = builder
        .open(object)
        .map_err(|error| classify_bpf_error(BpfStage::Open, error))?;
    open_skeleton
        .maps
        .flow_map
        .set_max_entries(config.max_flows)
        .map_err(|err| classify_map_error("flow_map", err))?;
    open_skeleton
        .maps
        .sample_budgets
        .set_max_entries(if config.sample_enabled {
            config.max_flows
        } else {
            1
        })
        .map_err(|err| classify_map_error("sample_budgets", err))?;
    if !config.sample_enabled {
        let default_entries = open_skeleton.maps.sample_events.max_entries();
        if let Some(size) = disabled_sample_ringbuf_size(system_page_size(), default_entries) {
            open_skeleton
                .maps
                .sample_events
                .set_max_entries(size)
                .map_err(|err| classify_map_error("sample_events", err))?;
        }
    }
    if !enabled {
        open_skeleton
            .maps
            .quality_syn
            .set_max_entries(1)
            .map_err(|err| classify_map_error("quality_syn", err))?;
        let entries = open_skeleton.maps.quality_events.max_entries();
        if let Some(size) = disabled_sample_ringbuf_size(system_page_size(), entries) {
            open_skeleton
                .maps
                .quality_events
                .set_max_entries(size)
                .map_err(|err| classify_map_error("quality_events", err))?;
        }
        open_skeleton
            .maps
            .quality_flows
            .set_max_entries(1)
            .map_err(|err| classify_map_error("quality_flows", err))?;
    }
    open_skeleton.progs.netqmon_attach_probe.set_autoload(false);
    if let Some(rodata) = open_skeleton.maps.rodata_data.as_deref_mut() {
        rodata.quality_basic_enabled = u8::from(enabled);
        rodata.quality_deep_enabled = u8::from(enabled);
        rodata.sample_enabled = u8::from(config.sample_enabled);
        rodata.sample_max_packets_per_direction =
            u32::from(config.sample_max_packets_per_direction);
        rodata.sample_max_bytes_per_packet =
            u32::try_from(config.sample_max_bytes_per_packet).unwrap_or(1024);
        rodata.sample_max_bytes_per_flow =
            u32::try_from(config.sample_max_bytes_per_flow).unwrap_or(4096);
    }
    bpf_token::load(open_skeleton).map_err(|error| classify_bpf_error(BpfStage::Load, error))
}

pub(super) fn run(config: AgentConfig) -> Result<(), AgentError> {
    let interface = config.interface.clone();
    let log_level = config.log_level;
    #[cfg(not(feature = "qos-client-priority"))]
    if config.policy_client_total_enabled {
        log_warn(
            log_level,
            format_args!(
                "client-total backend was requested but is not included in this Agent build"
            ),
        );
    }
    let configured_interfaces = config
        .interfaces
        .iter()
        .map(|name| resolve_interface(name).map(|ifindex| (name.clone(), ifindex)))
        .collect::<Result<Vec<_>, _>>()?;
    let network = network::discover(&config).map_err(AgentError::Runtime)?;
    probe_map_creation()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGINT, Arc::clone(&shutdown))
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    signal_hook::flag::register(SIGTERM, Arc::clone(&shutdown))
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    let session_boot_id = session_boot_id();
    let flow_policy_boot_id = session_boot_id.clone();
    let public_address = crate::public_ip::PublicAddress::spawn(Arc::clone(&shutdown));
    let policy_flows_enabled = Arc::new(AtomicBool::new(false));
    let flow_commands_enabled = Arc::new(AtomicBool::new(false));
    let flow_alias_cache = Arc::new(Mutex::new(PolicyFlowAliasCache::default()));
    let controller_endpoints = transport::controller_endpoints(&config.controller_url);
    let telemetry_queue =
        TelemetryQueue::spawn(&config, Arc::clone(&shutdown), session_boot_id.clone());
    let sample_queue = Arc::new(SampleQueue::spawn(
        &config,
        Arc::clone(&shutdown),
        session_boot_id.clone(),
    ));
    let sample_boot_epoch = boot_epoch_ms();
    let dns_observations = Arc::new(Mutex::new(Vec::new()));
    let discovery_observations = Arc::new(Mutex::new(Vec::new()));
    let devices = Arc::new(Mutex::new(DeviceObservationCache::default()));
    let conntrack = Arc::new(RwLock::new(Arc::new(ConntrackContext::discover())));
    let conntrack_stats = Arc::new(ConntrackStats::default());
    let capture_is_bridge = network
        .snapshot
        .interfaces
        .iter()
        .any(|candidate| candidate.name == interface && candidate.is_bridge);
    let (attach_ingress, attach_egress) = observation_hooks();
    let mut observation_interfaces =
        resolve_observation_interfaces(&configured_interfaces, capture_is_bridge)?;
    let mut managed_observed_ifindices = compute_observed_ifindex_entries(
        &config.interfaces,
        &observation_interfaces,
        capture_is_bridge,
    );
    let mut open_object = MaybeUninit::uninit();
    let mut fallback = MaybeUninit::uninit();
    let enabled = config.network_quality.enabled.unwrap_or(true);
    let (skeleton, quality_enabled) = match open_dataplane(&mut open_object, &config, enabled) {
        Ok(skel) => (skel, enabled),
        Err(error) if enabled => {
            log_warn(
                log_level,
                format_args!("Retrying BPF load without passive quality: {error}"),
            );
            (open_dataplane(&mut fallback, &config, false)?, false)
        }
        Err(error) => return Err(error),
    };
    #[cfg(feature = "qos-client-priority")]
    let priority_maps = Arc::new(Mutex::new(
        (|| -> anyhow::Result<_> {
            qos_priority_maps::PriorityMaps::new(
                MapHandle::try_from(&skeleton.maps.qos_clients_active)?,
                MapHandle::try_from(&skeleton.maps.qos_clients_empty)?,
                MapHandle::try_from(&skeleton.maps.qos_priority_ifb)?,
                MapHandle::try_from(&skeleton.maps.qos_priority_ingress_ports)?,
                MapHandle::try_from(&skeleton.maps.qos_priority_roots)?,
                MapHandle::try_from(&skeleton.maps.qos_priority_counters)?,
                MapHandle::try_from(&skeleton.maps.qos_internal_v4)?,
                MapHandle::try_from(&skeleton.maps.qos_internal_v6)?,
            )
        })()
        .map_err(|error| AgentError::Runtime(format!("QoS priority map gate: {error:#}")))?,
    ));
    #[cfg(feature = "qos-client-priority")]
    let qos_priority_runtime = match crate::linux::qos_priority_runtime::PriorityRuntime::prepare(
        &config,
        &observation_interfaces,
        Arc::clone(&priority_maps),
    ) {
        Ok(runtime) => runtime.map(|runtime| Arc::new(Mutex::new(runtime))),
        Err(error)
            if config.policy_client_total_enabled
                && !std::env::var_os("NETQMON_QOS_PRIORITY_CONFIG")
                    .is_some_and(|value| !value.is_empty())
                && error.is::<qos_priority_runtime::PriorityPreflightError>()
                && qos_priority_runtime::safe_preflight_fallback(&config).unwrap_or(false) =>
        {
            log_warn(
                log_level,
                format_args!(
                    "QoS priority preflight unavailable; retaining the existing policy backend: {error:#}"
                ),
            );
            None
        }
        Err(error) => {
            return Err(AgentError::Runtime(format!(
                "QoS priority runtime gate: {error:#}"
            )));
        }
    };
    #[cfg(feature = "qos-client-priority")]
    eprintln!("QoS priority BPF maps verified");
    #[cfg(feature = "qos-client-priority")]
    let priority_runtime_active = qos_priority_runtime.is_some();
    #[cfg(not(feature = "qos-client-priority"))]
    let priority_runtime_active = false;
    let tcx_supported = if config.attach_backend == crate::config::AttachBackend::Netlink
        || priority_runtime_active
    {
        false
    } else {
        capabilities::probe_tcx_backend(&config).is_ok()
    };
    let selected_backend = tc::requested_backend(config.attach_backend, tcx_supported);
    #[cfg(feature = "qos-client-path-probe")]
    let mut qos_path_probe = (|| -> anyhow::Result<_> {
        qos_path_probe::prepare(
            &config,
            &observation_interfaces,
            MapHandle::try_from(&skeleton.maps.qos_path_control)?,
            MapHandle::try_from(&skeleton.maps.qos_path_frames)?,
            MapHandle::try_from(&skeleton.maps.qos_path_overflow)?,
        )
    })()
    .map_err(|error| AgentError::Runtime(format!("QoS client path probe: {error:#}")))?;
    #[cfg(all(feature = "qos-client-priority", feature = "qos-client-path-probe"))]
    if let Some(probe) = &qos_path_probe {
        priority_maps
            .lock()
            .map_err(|_| AgentError::Runtime("QoS priority map lock poisoned".to_owned()))?
            .verify_idle_publication()
            .and_then(|evidence| probe.record_idle_priority_maps(&evidence))
            .map_err(|error| AgentError::Runtime(format!("QoS idle map publication: {error:#}")))?;
    }
    #[cfg(feature = "qos-compatibility-poc")]
    let mut qos_poc = (|| -> anyhow::Result<_> {
        qos_poc::prepare(
            &config,
            &observation_interfaces,
            MapHandle::try_from(&skeleton.maps.qos_poc_config_map)?,
            MapHandle::try_from(&skeleton.maps.qos_poc_observations)?,
            MapHandle::try_from(&skeleton.maps.observed_ifindexes)?,
        )
    })()
    .map_err(|error| AgentError::Runtime(format!("QoS compatibility gate: {error:#}")))?;
    for (&target_ifindex, &kind) in &managed_observed_ifindices {
        let key = target_ifindex.to_ne_bytes();
        skeleton
            .maps
            .observed_ifindexes
            .update(&key, &[kind], MapFlags::ANY)
            .map_err(|error| AgentError::Runtime(error.to_string()))?;
    }
    publish_l3_ifindices(&skeleton.maps.l3_ifindexes, &observation_interfaces)?;
    let attach_tcx = |targets: &[(String, i32)]| {
        targets
            .iter()
            .map(|(_, target_ifindex)| {
                tc::TcxLinks::attach(
                    *target_ifindex,
                    &skeleton.progs.netqmon_ingress,
                    &skeleton.progs.netqmon_egress,
                    config.attach_order,
                    attach_ingress,
                    attach_egress,
                )
                .map(tc::AttachLinks::Tcx)
            })
            .collect::<libbpf_rs::Result<Vec<_>>>()
    };
    let attach_netlink = |targets: &[(String, i32)]| {
        targets
            .iter()
            .map(|(_, target_ifindex)| {
                tc::NetlinkHooks::attach(
                    *target_ifindex,
                    skeleton.progs.netqmon_ingress.as_fd(),
                    skeleton.progs.netqmon_egress.as_fd(),
                    config.attach_order,
                    attach_ingress,
                    attach_egress,
                )
                .map(tc::AttachLinks::Netlink)
            })
            .collect::<libbpf_rs::Result<Vec<_>>>()
    };
    let (mut active_backend, mut hooks) = match selected_backend {
        tc::ActiveBackend::Tcx => match attach_tcx(&observation_interfaces) {
            Ok(links) => (tc::ActiveBackend::Tcx, links),
            Err(error) if config.attach_backend == crate::config::AttachBackend::Auto => {
                log_warn(
                    log_level,
                    format_args!("TCX attach failed ({error}); falling back to netlink TC"),
                );
                (
                    tc::ActiveBackend::Netlink,
                    attach_netlink(&observation_interfaces)
                        .map_err(|error| classify_tc_error(&interface, error))?,
                )
            }
            Err(error) => return Err(classify_tc_error(&interface, error)),
        },
        tc::ActiveBackend::Netlink => (
            tc::ActiveBackend::Netlink,
            attach_netlink(&observation_interfaces)
                .map_err(|error| classify_tc_error(&interface, error))?,
        ),
    };
    let mut hooks_attached = hooks.len() == observation_interfaces.len()
        && hooks.iter().all(tc::AttachLinks::covers_required_hooks);
    #[cfg(feature = "qos-compatibility-poc")]
    if let Some(poc) = &mut qos_poc {
        poc.activate(
            &skeleton.progs.netqmon_qos_poc_match,
            &skeleton.progs.netqmon_qos_poc_ifb,
            &skeleton.progs.netqmon_qos_poc_lan_egress,
        )
        .map_err(|error| AgentError::Runtime(format!("QoS compatibility gate: {error:#}")))?;
    }
    #[cfg(feature = "qos-client-priority")]
    if let Some(runtime) = &qos_priority_runtime {
        let activation = runtime
            .lock()
            .map_err(|_| AgentError::Runtime("QoS priority runtime lock poisoned".to_owned()))?
            .activate(
                &skeleton.progs.netqmon_qos_priority_match,
                &skeleton.progs.netqmon_qos_priority_ifb,
                &skeleton.maps.observed_ifindexes,
            );
        if let Err(error) = activation {
            if let Ok(mut runtime) = runtime.lock() {
                let _ = runtime.shutdown(&skeleton.maps.observed_ifindexes);
            }
            return Err(AgentError::Runtime(format!(
                "QoS priority activation: {error:#}"
            )));
        }
    }
    #[cfg(feature = "qos-client-path-probe")]
    if let Some(probe) = &mut qos_path_probe {
        if let Err(error) = probe.activate(&skeleton.progs.netqmon_qos_path_egress) {
            #[cfg(feature = "qos-client-priority")]
            if let Some(runtime) = &qos_priority_runtime
                && let Ok(mut runtime) = runtime.lock()
            {
                let _ = runtime.shutdown(&skeleton.maps.observed_ifindexes);
            }
            return Err(AgentError::Runtime(format!(
                "QoS client path probe: {error:#}"
            )));
        }
    }
    let policy_drop_map = match MapHandle::try_from(&skeleton.maps.policy_drop_counters) {
        Ok(map) => Some(map),
        Err(error) => {
            log_warn(
                log_level,
                format_args!("BPF policy drop counter map is unavailable: {error}"),
            );
            None
        }
    };
    let flow_verdict_writer = match (
        MapHandle::try_from(&skeleton.maps.flow_verdict_map),
        MapHandle::try_from(&skeleton.maps.endpoint_blocks),
        MapHandle::try_from(&skeleton.maps.bss),
    ) {
        (Ok(verdict_map), Ok(endpoint_map), Ok(policy_state_map)) => {
            crate::policy::flow_verdict::FlowVerdictWriter::new(
                verdict_map,
                endpoint_map,
                policy_state_map,
                policy_drop_map,
            )
        }
        (verdict_result, endpoint_result, state_result) => {
            log_warn(
                log_level,
                format_args!(
                    "application flow verdict maps are unavailable: verdict_map={:?}; endpoint_map={:?}; policy_state_map={:?}",
                    verdict_result.err(),
                    endpoint_result.err(),
                    state_result.err()
                ),
            );
            crate::policy::flow_verdict::FlowVerdictWriter::unavailable()
        }
    };
    let flow_map_ready = flow_verdict_writer.ready();
    let flow_bpf_ready = Arc::new(AtomicBool::new(flow_map_ready && hooks_attached));
    policy_flows_enabled.store(
        flow_bpf_ready.load(Ordering::Acquire)
            && !std::path::Path::new(&config.policy_disabled_path).exists(),
        Ordering::Release,
    );
    if !flow_bpf_ready.load(Ordering::Acquire) {
        log_warn(
            log_level,
            format_args!(
                "application flow enforcement is unavailable; exact flow commands will fail open"
            ),
        );
    }
    let shared_network = Arc::new(network.clone());
    #[cfg(feature = "qos-client-priority")]
    let (priority_delivery_handle, priority_ifb_ifindex) = qos_priority_runtime
        .as_ref()
        .and_then(|runtime| runtime.lock().ok())
        .map_or((None, None), |runtime| {
            (
                Some(runtime.delivery_snapshot_handle()),
                Some(runtime.ifb_ifindex_handle()),
            )
        });
    #[cfg(feature = "qos-client-priority")]
    let (priority_membership_tx, priority_membership_rx) = if qos_priority_runtime.is_some() {
        let (tx, rx) = tokio::sync::watch::channel::<Option<Vec<(String, i32)>>>(None);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let policy_receiver = crate::policy::receiver::PolicyReceiver::spawn(
        config.clone(),
        session_boot_id.clone(),
        telemetry_queue.policy_credentials(),
        Arc::clone(&policy_flows_enabled),
        Arc::clone(&flow_commands_enabled),
        Arc::clone(&flow_alias_cache),
        Arc::clone(&conntrack),
        Arc::clone(&shared_network),
        flow_verdict_writer,
        Arc::clone(&flow_bpf_ready),
        Arc::clone(&shutdown),
        #[cfg(feature = "qos-client-priority")]
        qos_priority_runtime.clone(),
        #[cfg(feature = "qos-client-priority")]
        priority_membership_rx,
    );
    let observation_names = observation_interfaces
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut quality = if quality_enabled {
        crate::quality_passive::Reader::new(
            &skeleton.maps.quality_events,
            Arc::clone(&shared_network),
            Arc::clone(&conntrack),
        )
        .map_err(|err| {
            log_warn(
                log_level,
                format_args!("Passive quality reader unavailable: {err}"),
            )
        })
        .ok()
    } else {
        None
    };
    crate::quality_passive::AVAILABLE.store(quality.is_some(), Ordering::Release);
    crate::quality_passive::RETRANSMISSION_AVAILABLE.store(
        quality.is_some()
            && shared_network.snapshot.flow_offloading == Some(false)
            && shared_network.snapshot.flow_offloading_hw == Some(false),
        Ordering::Release,
    );
    let quality_worker = crate::quality::runtime::spawn(
        &config,
        session_boot_id.clone(),
        telemetry_queue.policy_credentials(),
        Arc::clone(&shutdown),
    );
    let mut ring_buffer_builder = RingBufferBuilder::new();
    let captured_dns_observations = Arc::clone(&dns_observations);
    let dns_network = Arc::clone(&shared_network);
    let dns_log_level = log_level;
    ring_buffer_builder
        .add(&skeleton.maps.dns_events, move |bytes| {
            match DnsEvent::try_from(bytes) {
                Ok(event) => {
                    if dns_network.is_excluded_device_address(event.client_address) {
                        return 0;
                    }
                    log_debug(
                        dns_log_level,
                        format_args!(
                            "dns event ip={} client={} packet_length={} payload_length={} truncated={}",
                            if event.client_address.is_ipv4() { 4 } else { 6 },
                            event.client_address,
                            event.packet_length,
                            event.payload.len(),
                            event.truncated
                        ),
                    );
                    let is_truncated = event.truncated
                        || (event.payload.len() >= DNS_MAX_PAYLOAD_LENGTH
                            && event.packet_length > DNS_MAX_PAYLOAD_LENGTH as u32);
                    let observed_at = std::time::SystemTime::now();
                    let parsed = parse_response(&event.payload);
                    drop(event.payload);
                    match parsed {
                        Ok(response) => {
                            log_debug(
                                dns_log_level,
                                format_args!(
                                    "dns response client={} qname={} rcode={} answers={:?}",
                                    event.client_address,
                                    response.qname,
                                    response.rcode,
                                    response.answers
                                ),
                            );
                            for observation in observations(event.client_address, response, observed_at) {
                                let observed_at_ms = observation
                                    .observed_at
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map_or(0, |duration| duration.as_millis());
                                log_debug(
                                    dns_log_level,
                                    format_args!(
                                        "dns observation client_addr={} domain={} answer_ip={} record_type={} ttl={} observed_at={}",
                                        observation.client_addr,
                                        observation.domain,
                                        observation.answer_ip,
                                        observation.record_type,
                                        observation.ttl,
                                        observed_at_ms
                                    ),
                                );
                                if let Ok(mut pending) = captured_dns_observations.lock() {
                                    pending.push(telemetry::dns(observation));
                                }
                            }
                        }
                        Err(error) => {
                            if is_truncated {
                                log_debug(
                                    dns_log_level,
                                    format_args!(
                                        "truncated DNS response parse failed: {error} (client={} packet_length={})",
                                        event.client_address, event.packet_length
                                    ),
                                );
                            } else {
                                log_warn(
                                    dns_log_level,
                                    format_args!("DNS response parse failed: {error}"),
                                );
                            }
                        }
                    }
                }
                Err(error) => log_warn(
                    dns_log_level,
                    format_args!("DNS ring buffer event decode failed: {error}"),
                ),
            }
            0
        })
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    let pending_sample_events = Arc::new(PendingSampleEvents::new(PENDING_SAMPLE_EVENT_CAPACITY));
    if config.sample_enabled {
        let captured_sample_events = Arc::clone(&pending_sample_events);
        ring_buffer_builder
            .add(&skeleton.maps.sample_events, move |bytes| {
                captured_sample_events.push(bytes);
                0
            })
            .map_err(|error| AgentError::Runtime(error.to_string()))?;
    }
    let captured_devices = Arc::clone(&devices);
    let dhcp_network = Arc::clone(&shared_network);
    let dhcp_log_level = log_level;
    ring_buffer_builder
        .add(&skeleton.maps.dhcp_events, move |bytes| {
            match DhcpEvent::try_from(bytes) {
                Ok(event) => match parse_packet(&event.payload) {
                    Ok(observation) => {
                        let Some(address) = observation.device_address(&dhcp_network) else {
                            return 0;
                        };
                        log_debug(
                            dhcp_log_level,
                            format_args!(
                                "dhcp observation mac={} ip={} hostname={} prl_len={} vendor_class={} client_id_len={}",
                                observation.mac,
                                address,
                                observation.hostname.as_deref().unwrap_or("-"),
                                observation.metadata.parameter_request_list.len(),
                                observation.metadata.vendor_class.as_deref().unwrap_or("-"),
                                observation.metadata.client_identifier.len()
                            ),
                        );
                        if let Ok(mut devices) = captured_devices.lock() {
                            devices.observe(
                                observation.mac,
                                Some(address),
                                observation.hostname.as_deref(),
                                Some(observation.metadata),
                                SystemTime::now(),
                            );
                        }
                    }
                    Err(error) => log_warn(
                        dhcp_log_level,
                        format_args!("DHCP packet parse failed: {error}"),
                    ),
                },
                Err(error) => log_warn(
                    dhcp_log_level,
                    format_args!("DHCP ring buffer event decode failed: {error}"),
                ),
            }
            0
        })
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    let captured_discovery = Arc::clone(&discovery_observations);
    let discovery_network = Arc::clone(&shared_network);
    let discovery_log_level = log_level;
    let discovery_processor = Arc::new(Mutex::new(discovery::DiscoveryProcessor::default()));
    let captured_processor = Arc::clone(&discovery_processor);
    ring_buffer_builder
        .add(&skeleton.maps.discovery_events, move |bytes| {
            if let Ok(mut processor) = captured_processor.lock() {
                let observed_at = telemetry::unix_ms(SystemTime::now());
                match processor.process_with_filter(bytes, observed_at, Instant::now(), |ip| {
                    !discovery_network.is_excluded_device_address(ip)
                }) {
                    Ok(observations) => {
                        if let Ok(mut pending) = captured_discovery.lock() {
                            let available = 10_000_usize.saturating_sub(pending.len());
                            pending.extend(observations.into_iter().take(available));
                        }
                    }
                    Err(error) => log_debug(
                        discovery_log_level,
                        format_args!("device discovery parse/decode failed: {error}"),
                    ),
                }
            }
            0
        })
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    let ring_buffer = ring_buffer_builder
        .build()
        .map_err(|error| AgentError::Runtime(error.to_string()))?;
    let mut flow_runtime = FlowRuntime::new_for_boot(
        flow_policy_boot_id.clone(),
        Duration::from_secs(config.tcp_idle_timeout_seconds),
        Duration::from_secs(config.udp_idle_timeout_seconds),
    );
    let poll_interval = Duration::from_millis(config.poll_interval_ms);
    let batch_interval = Duration::from_millis(config.batch_interval_ms);
    let asymmetry_window = batch_interval.max(poll_interval);
    let started = Instant::now();
    let boot_epoch_ms = boot_epoch_ms();
    crate::quality_passive::wire::initialize(&flow_policy_boot_id, boot_epoch_ms);
    let mut next_poll = Instant::now() + poll_interval;
    let mut next_batch = Instant::now() + batch_interval;
    let mut next_asymmetry_window = Instant::now() + asymmetry_window;
    let mut next_interface_reconcile = Instant::now() + Duration::from_secs(1);
    let mut last_interface_reconcile_error = None::<String>;
    let mut next_neighbor_refresh = Instant::now();
    let mut next_dhcp_lease_refresh = Instant::now();
    let mut next_discovery_report = Instant::now() + Duration::from_secs(30);
    let mut next_conntrack_refresh = Instant::now();
    let mut next_sample_conntrack_refresh = Instant::now();
    let mut next_sample_budget_gc = Instant::now() + SAMPLE_BUDGET_GC_INTERVAL;
    let mut sample_budget_gc = SampleBudgetGc::default();
    let mut deferred_sample_events = VecDeque::new();
    let batch_byte_limit =
        telemetry::MAX_UNCOMPRESSED_BATCH_BYTES.min(config.telemetry_retry_buffer_bytes);
    let mut pending_flows = telemetry::PendingFlows::with_limits(
        telemetry::MAX_FLOWS_PER_TELEMETRY_BATCH,
        batch_byte_limit,
    );
    let mut ignored_flow_bytes = 0_u64;
    let mut ignored_flow_packets = 0_u64;
    let mut policy_flow_cache_full = 0_u64;
    let mut policy_flow_partial_coverage = 0_u64;
    let mut asymmetry = AsymmetryDetector::default();
    let mut topology_warnings = network.snapshot.warnings.clone();
    let diagnostics_hub = Arc::new(crate::diagnostics::DiagnosticsHub::new(
        config.diagnostics_enabled,
        u64::from(config.max_flows),
        u64::from(if config.sample_enabled {
            config.max_flows
        } else {
            1
        }),
        config.poll_interval_ms,
        conntrack_stats.clone(),
        telemetry_queue.transport_stats().clone(),
    ));
    let socket_path = crate::diagnostics::default_socket_path();
    let _diagnostics_server = match crate::diagnostics::DiagnosticsServer::start(
        socket_path.clone(),
        diagnostics_hub.clone(),
    ) {
        Ok(server) => Some(server),
        Err(err) => {
            log_warn(
                log_level,
                format_args!(
                    "failed to start diagnostics IPC server at {}: {err}",
                    socket_path.display()
                ),
            );
            None
        }
    };
    let mut last_poll_duration_us: u64;
    let mut last_keys_scanned: u64;
    let mut last_sample_budget_entries: u64 = 0;
    let mut last_neighbor_refresh_duration_us = 0_u64;
    let mut last_dhcp_lease_refresh_duration_us = 0_u64;
    let kernel_version = read_trimmed("/proc/sys/kernel/osrelease");
    let platform = crate::platform::detect();
    let openwrt_version = platform.openwrt_version.clone();
    let offload_status = hardware_flow_offload_status_with_config(&config.platform);
    let mut interface_counter = InterfaceCounterSanity::new(
        &interface,
        config.interface_counter_sanity_enabled,
        config.interface_counter_min_bytes,
        config.interface_counter_max_unaccounted_ratio,
    );
    #[cfg(feature = "qos-client-priority")]
    let mut pending_priority_membership_sync = false;

    log_info(
        log_level,
        format_args!(
            "attached {active_backend} {} to {observation_names} (configured {interface})",
            hook_description(attach_ingress, attach_egress, hooks.len())
        ),
    );
    while !shutdown.load(Ordering::Relaxed) {
        if let Some(reader) = quality.as_mut()
            && let Err(error) =
                reader.tick(&skeleton.maps.quality_control, &skeleton.maps.quality_stats)
        {
            log_warn(log_level, format_args!("Passive quality disabled: {error}"));
            let _ =
                skeleton
                    .maps
                    .quality_control
                    .update(&0u32.to_ne_bytes(), &[0; 20], MapFlags::ANY);
            crate::quality_passive::AVAILABLE.store(false, Ordering::Release);
            crate::quality_passive::set_mode(false, false, false);
            quality = None;
        }
        if let Err(error) = ring_buffer.consume() {
            log_warn(
                log_level,
                format_args!("DNS ring buffer consume failed: {error}"),
            );
        }
        let now = Instant::now();
        if now >= next_interface_reconcile {
            next_interface_reconcile = now + Duration::from_secs(1);
            let refreshed_configured = config
                .interfaces
                .iter()
                .map(|name| resolve_interface(name).map(|ifindex| (name.clone(), ifindex)))
                .collect::<Result<Vec<_>, _>>();
            let refreshed_capture_is_bridge = Path::new("/sys/class/net")
                .join(&interface)
                .join("bridge")
                .exists();
            let refreshed_observation = refreshed_configured.and_then(|configured| {
                resolve_observation_interfaces(&configured, refreshed_capture_is_bridge)
            });
            match refreshed_observation {
                Ok(refreshed_observation) => {
                    let refreshed_is_empty = refreshed_observation.is_empty();
                    let interfaces_changed = refreshed_observation != observation_interfaces;
                    #[cfg(feature = "qos-client-priority")]
                    if interfaces_changed {
                        pending_priority_membership_sync = true;
                    }
                    if interfaces_changed || !hooks_attached {
                        #[cfg(feature = "qos-client-path-probe")]
                        if let Some(probe) = &mut qos_path_probe {
                            probe
                                .disable("observation interfaces or hooks changed")
                                .map_err(|error| AgentError::Runtime(error.to_string()))?;
                        }
                        flow_bpf_ready.store(false, Ordering::Release);
                        if interfaces_changed {
                            hooks.clear();
                            hooks_attached = false;
                            if let Ok(mut aliases) = flow_alias_cache.lock() {
                                aliases.clear();
                            }
                            let mut cleanup_errors = Vec::new();
                            for map in [
                                &skeleton.maps.flow_verdict_map,
                                &skeleton.maps.endpoint_blocks,
                            ] {
                                for key in map.keys().collect::<Vec<_>>() {
                                    if let Err(error) = map.delete(&key) {
                                        cleanup_errors.push(error.to_string());
                                    }
                                }
                            }
                            for key in skeleton.maps.l3_ifindexes.keys().collect::<Vec<_>>() {
                                if let Err(error) = skeleton.maps.l3_ifindexes.delete(&key) {
                                    cleanup_errors.push(error.to_string());
                                }
                            }
                            if !cleanup_errors.is_empty() {
                                let detail = format!(
                                    "could not clear interface-scoped BPF state: {}",
                                    cleanup_errors.join("; ")
                                );
                                if last_interface_reconcile_error.as_ref() != Some(&detail) {
                                    log_warn(log_level, format_args!("{detail}"));
                                }
                                last_interface_reconcile_error = Some(detail);
                                continue;
                            }
                            observation_interfaces = refreshed_observation.clone();
                        }
                        if !refreshed_observation.is_empty() {
                            observation_interfaces = refreshed_observation;
                            let mut observed_map_ready = true;
                            let next_observed = compute_observed_ifindex_entries(
                                &config.interfaces,
                                &observation_interfaces,
                                refreshed_capture_is_bridge,
                            );
                            let (stale_ifindices, upsert_ifindices) =
                                reconcile_observed_ifindex_diff(
                                    &managed_observed_ifindices,
                                    &next_observed,
                                );
                            // Preserve unmanaged IFB entries inserted by QoS runtimes
                            // so bridge hotplug / Wi-Fi reload never double-counts upload.
                            for stale in stale_ifindices {
                                match skeleton
                                    .maps
                                    .observed_ifindexes
                                    .delete(&stale.to_ne_bytes())
                                {
                                    Ok(()) => {}
                                    Err(error)
                                        if error.kind() == libbpf_rs::ErrorKind::NotFound => {}
                                    Err(error) => {
                                        observed_map_ready = false;
                                        let detail = format!(
                                            "could not remove stale observed interface index {stale}: {error}"
                                        );
                                        if last_interface_reconcile_error.as_ref() != Some(&detail)
                                        {
                                            log_warn(log_level, format_args!("{detail}"));
                                        }
                                        last_interface_reconcile_error = Some(detail);
                                    }
                                }
                            }
                            for (target_ifindex, kind) in upsert_ifindices {
                                let key = target_ifindex.to_ne_bytes();
                                if let Err(error) = skeleton.maps.observed_ifindexes.update(
                                    &key,
                                    &[kind],
                                    MapFlags::ANY,
                                ) {
                                    observed_map_ready = false;
                                    let detail = format!(
                                        "could not refresh observed interface index {target_ifindex}: {error}"
                                    );
                                    if last_interface_reconcile_error.as_ref() != Some(&detail) {
                                        log_warn(log_level, format_args!("{detail}"));
                                    }
                                    last_interface_reconcile_error = Some(detail);
                                }
                            }
                            if observed_map_ready {
                                managed_observed_ifindices = next_observed;
                            }
                            if let Err(error) = publish_l3_ifindices(
                                &skeleton.maps.l3_ifindexes,
                                &observation_interfaces,
                            ) {
                                observed_map_ready = false;
                                let detail =
                                    format!("could not refresh L3 interface indices: {error}");
                                if last_interface_reconcile_error.as_ref() != Some(&detail) {
                                    log_warn(log_level, format_args!("{detail}"));
                                }
                                last_interface_reconcile_error = Some(detail);
                            }
                            #[cfg(feature = "qos-client-priority")]
                            if let Some(ifb_atomic) = &priority_ifb_ifindex {
                                let ifb_ifindex = ifb_atomic.load(Ordering::Acquire);
                                if ifb_ifindex != 0
                                    && let Err(error) = skeleton.maps.observed_ifindexes.update(
                                        &ifb_ifindex.to_ne_bytes(),
                                        &[1],
                                        MapFlags::ANY,
                                    )
                                {
                                    observed_map_ready = false;
                                    let detail = format!(
                                        "could not restore Priority IFB observed index {ifb_ifindex}: {error}"
                                    );
                                    if last_interface_reconcile_error.as_ref() != Some(&detail) {
                                        log_warn(log_level, format_args!("{detail}"));
                                    }
                                    last_interface_reconcile_error = Some(detail);
                                }
                            }
                            if observed_map_ready {
                                let attached = match active_backend {
                                    tc::ActiveBackend::Tcx => {
                                        match attach_tcx(&observation_interfaces) {
                                            Ok(links) => Ok((tc::ActiveBackend::Tcx, links)),
                                            Err(error)
                                                if config.attach_backend
                                                    == crate::config::AttachBackend::Auto =>
                                            {
                                                log_warn(
                                                    log_level,
                                                    format_args!(
                                                        "TCX reattach failed ({error}); falling back to netlink TC"
                                                    ),
                                                );
                                                attach_netlink(&observation_interfaces).map(
                                                    |links| (tc::ActiveBackend::Netlink, links),
                                                )
                                            }
                                            Err(error) => Err(error),
                                        }
                                    }
                                    tc::ActiveBackend::Netlink => {
                                        attach_netlink(&observation_interfaces)
                                            .map(|links| (tc::ActiveBackend::Netlink, links))
                                    }
                                };
                                match attached {
                                    Ok((backend, new_hooks)) => {
                                        active_backend = backend;
                                        hooks = new_hooks;
                                        hooks_attached = hooks.len()
                                            == observation_interfaces.len()
                                            && hooks
                                                .iter()
                                                .all(tc::AttachLinks::covers_required_hooks);
                                        let ready = flow_map_ready && hooks_attached;
                                        flow_bpf_ready.store(ready, Ordering::Release);
                                        if ready {
                                            last_interface_reconcile_error = None;
                                            let names = observation_interfaces
                                                .iter()
                                                .map(|(name, _)| name.as_str())
                                                .collect::<Vec<_>>()
                                                .join(", ");
                                            log_info(
                                                log_level,
                                                format_args!(
                                                    "reattached {active_backend} observation hooks to {names} after interface change"
                                                ),
                                            );
                                            #[cfg(feature = "qos-client-priority")]
                                            if pending_priority_membership_sync
                                                && let Some(tx) = &priority_membership_tx
                                            {
                                                let _ =
                                                    tx.send(Some(observation_interfaces.clone()));
                                                pending_priority_membership_sync = false;
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        hooks_attached = false;
                                        let detail = format!(
                                            "could not reattach observation hooks: {error}"
                                        );
                                        if last_interface_reconcile_error.as_ref() != Some(&detail)
                                        {
                                            log_warn(log_level, format_args!("{detail}"));
                                        }
                                        last_interface_reconcile_error = Some(detail);
                                    }
                                }
                            } else {
                                hooks_attached = false;
                            }
                        }
                    }
                    if refreshed_is_empty {
                        flow_bpf_ready.store(false, Ordering::Release);
                    }
                }
                Err(error) => {
                    flow_bpf_ready.store(false, Ordering::Release);
                    if !observation_interfaces.is_empty() {
                        hooks.clear();
                        hooks_attached = false;
                        observation_interfaces.clear();
                        if let Ok(mut aliases) = flow_alias_cache.lock() {
                            aliases.clear();
                        }
                        let mut cleanup_errors = Vec::new();
                        for map in [
                            &skeleton.maps.flow_verdict_map,
                            &skeleton.maps.endpoint_blocks,
                        ] {
                            for key in map.keys().collect::<Vec<_>>() {
                                if let Err(error) = map.delete(&key) {
                                    cleanup_errors.push(error.to_string());
                                }
                            }
                        }
                        if !cleanup_errors.is_empty() {
                            log_warn(
                                log_level,
                                format_args!(
                                    "could not clear interface-scoped BPF verdicts: {}",
                                    cleanup_errors.join("; ")
                                ),
                            );
                        }
                    }
                    let detail = error.to_string();
                    if last_interface_reconcile_error.as_ref() != Some(&detail) {
                        log_warn(
                            log_level,
                            format_args!(
                                "configured observation interface is unavailable: {detail}"
                            ),
                        );
                    }
                    last_interface_reconcile_error = Some(detail);
                }
            }
        }
        if !policy_flows_enabled.load(Ordering::Acquire)
            && let Ok(mut aliases) = flow_alias_cache.lock()
        {
            aliases.clear();
        }
        let mut conntrack_refreshed_this_iteration = false;
        if now >= next_conntrack_refresh {
            let refresh_started = Instant::now();
            let refreshed = Arc::new(ConntrackContext::discover());
            conntrack_stats.record_refresh(
                true,
                refreshed.len(),
                refresh_started.elapsed().as_micros() as u64,
            );
            if let Ok(mut current) = conntrack.write() {
                *current = refreshed;
                conntrack_refreshed_this_iteration = true;
            }
            next_conntrack_refresh = now + Duration::from_secs(5);
            next_sample_conntrack_refresh = now + SAMPLE_CONNTRACK_REFRESH_INTERVAL;
        }
        if config.sample_enabled {
            #[cfg(feature = "qos-client-priority")]
            let sample_priority_delivery = priority_delivery_handle
                .as_ref()
                .and_then(|handle| handle.lock().ok())
                .map(|snapshot| snapshot.clone());
            #[cfg(not(feature = "qos-client-priority"))]
            let sample_priority_delivery: Option<(BTreeMap<String, i32>, Option<i32>)> = None;
            process_pending_sample_events(
                pending_sample_events.drain(),
                &mut deferred_sample_events,
                &pending_sample_events,
                &sample_queue,
                &network,
                &conntrack,
                &conntrack_stats,
                &controller_endpoints,
                sample_boot_epoch,
                &flow_policy_boot_id,
                policy_flows_enabled.load(Ordering::Acquire),
                &flow_alias_cache,
                &devices,
                &config.interface,
                &observation_interfaces,
                sample_priority_delivery.as_ref(),
                &mut policy_flow_cache_full,
                &mut policy_flow_partial_coverage,
                now,
                &mut next_sample_conntrack_refresh,
                &mut conntrack_refreshed_this_iteration,
            );
        }
        if now >= next_discovery_report {
            if let Ok(mut processor) = discovery_processor.lock() {
                let (dedup_entries, http_dedup_entries) = processor.dedup_entries();
                let device_count = devices
                    .lock()
                    .map(|devices| devices.snapshot().len() as u64)
                    .unwrap_or(0);
                diagnostics_hub.update_device_discovery(
                    device_count,
                    dedup_entries as u64,
                    http_dedup_entries as u64,
                );
                let parse_failed = processor
                    .counters
                    .discovery_parse_failed
                    .saturating_add(processor.counters.discovery_decode_failed);
                diagnostics_hub.update_discovery_metrics(
                    processor.counters.discovery_packets,
                    parse_failed,
                    processor.counters.discovery_duplicate,
                );
                log_debug(
                    log_level,
                    format_args!("discovery counters: {:?}", processor.counters),
                );
                let failures = std::mem::take(&mut processor.failures_since_report);
                if failures != 0 {
                    log_debug(
                        log_level,
                        format_args!(
                            "device discovery parse/decode failures in last 30s: {failures}; totals: {:?}",
                            processor.counters
                        ),
                    );
                }
            }
            next_discovery_report = now + Duration::from_secs(30);
        }
        if now >= next_neighbor_refresh {
            let refresh_started = Instant::now();
            if let Ok(mut devices) = devices.lock() {
                // One-arm sampling runs on bridge members, while L3 ARP/NDP
                // neighbors belong to the configured bridge master. Include
                // both identities so real devices can be registered and used
                // by Controller policies; member-only discovery is empty.
                for target_ifindex in
                    compute_observed_ingress_ifindices(&config.interfaces, &observation_interfaces)
                {
                    refresh_neighbors(
                        &mut devices,
                        u32::try_from(target_ifindex).unwrap_or_default(),
                        &network,
                        log_level,
                    );
                }
                log_device_snapshot(&devices, log_level);
            }
            last_neighbor_refresh_duration_us = refresh_started.elapsed().as_micros() as u64;
            diagnostics_hub.update_refresh_durations(
                last_neighbor_refresh_duration_us,
                last_dhcp_lease_refresh_duration_us,
            );
            next_neighbor_refresh = now + NEIGHBOR_REFRESH_INTERVAL;
        }
        if now >= next_dhcp_lease_refresh {
            let refresh_started = Instant::now();
            if let Ok(mut devices) = devices.lock() {
                refresh_dhcp_leases(&mut devices, &network, &config, platform.kind, log_level);
            }
            last_dhcp_lease_refresh_duration_us = refresh_started.elapsed().as_micros() as u64;
            diagnostics_hub.update_refresh_durations(
                last_neighbor_refresh_duration_us,
                last_dhcp_lease_refresh_duration_us,
            );
            next_dhcp_lease_refresh = now + DHCP_LEASE_REFRESH_INTERVAL;
        }
        if now >= next_poll {
            let poll_start = Instant::now();
            let monotonic_ns = monotonic_ns();
            if config.sample_enabled && now >= next_sample_budget_gc {
                last_sample_budget_entries = sample_budget_gc.run(
                    &skeleton.maps.sample_budgets,
                    monotonic_ns,
                    config.tcp_idle_timeout_seconds,
                    config.udp_idle_timeout_seconds,
                );
                next_sample_budget_gc = now + SAMPLE_BUDGET_GC_INTERVAL;
            }
            match read_flow_map(
                &skeleton.maps.flow_map,
                monotonic_ns,
                config.tcp_idle_timeout_seconds,
                config.udp_idle_timeout_seconds,
            ) {
                Ok(snapshot) => {
                    last_keys_scanned = snapshot.keys_scanned;
                    let retained_entries = snapshot.retained_entries;
                    let budget_already_used =
                        conntrack_refreshed_this_iteration || now < next_sample_conntrack_refresh;
                    let mut conntrack_refresh_budget = ConntrackRefreshBudget {
                        attempted: budget_already_used,
                    };
                    let mut conntrack_snapshot = current_conntrack_snapshot(&conntrack);
                    let device_snapshot = devices
                        .lock()
                        .map(|devices| devices.resolver_snapshot())
                        .unwrap_or_default();
                    let lifecycle_now = started.elapsed();
                    let runtime_update = flow_runtime.update_with_policy_ids(
                        snapshot.flows,
                        lifecycle_now,
                        policy_flows_enabled.load(Ordering::Acquire),
                    );
                    if policy_flows_enabled.load(Ordering::Acquire)
                        && let Ok(mut aliases) = flow_alias_cache.lock()
                    {
                        aliases.prune(now, Duration::from_secs(120), Duration::from_secs(30));
                    }
                    let flows_changed = runtime_update.deltas.len() as u64;
                    let flows_idle = runtime_update
                        .lifecycle_events
                        .iter()
                        .filter(|event| event.state == FlowState::Idle)
                        .count() as u64;
                    let flows_ended = runtime_update
                        .lifecycle_events
                        .iter()
                        .filter(|event| event.state == FlowState::End)
                        .count() as u64;
                    #[cfg(feature = "qos-client-priority")]
                    let priority_delivery_snapshot = priority_delivery_handle
                        .as_ref()
                        .and_then(|handle| handle.lock().ok())
                        .map(|snapshot| snapshot.clone());
                    for mut delta in runtime_update.deltas {
                        if let Some(flow) = normalize_with_current_conntrack(
                            &delta.key,
                            &network,
                            &mut conntrack_snapshot,
                            &conntrack,
                            &conntrack_stats,
                            &mut conntrack_refresh_budget,
                        ) {
                            if flow.scope == crate::normalization::FlowScope::RouterLocal {
                                diagnostics_hub.record_router_local(1, delta.bytes, delta.packets);
                                continue;
                            }
                            if flow.scope == crate::normalization::FlowScope::Ignored {
                                ignored_flow_bytes = ignored_flow_bytes.saturating_add(delta.bytes);
                                ignored_flow_packets =
                                    ignored_flow_packets.saturating_add(delta.packets);
                                continue;
                            }
                            diagnostics_hub.record_emitted(1, delta.bytes, delta.packets);
                            asymmetry.observe(delta.key.protocol, flow.direction, delta.packets);
                            let resolved_mac = device_snapshot.get(&flow.client_addr).copied();
                            #[cfg(feature = "qos-client-priority")]
                            let client_mac = resolved_mac
                                .map_or_else(|| "unknown".to_owned(), |mac| mac.to_string());
                            #[cfg(feature = "qos-client-priority")]
                            let priority_delivery_ifindex = priority_delivery_snapshot
                                .as_ref()
                                .and_then(|(map, fallback)| {
                                    map.get(&client_mac).copied().or(*fallback)
                                })
                                .map(|ifindex| ifindex as i32);
                            #[cfg(not(feature = "qos-client-priority"))]
                            let priority_delivery_ifindex: Option<i32> = None;
                            if log_enabled(log_level, LogLevel::Debug) {
                                let debug_mac = resolved_mac
                                    .map_or_else(|| "unknown".to_owned(), |mac| mac.to_string());
                                log_debug(
                                    log_level,
                                    format_args!(
                                        "flow delta ip={} protocol={} client={}:{} remote={}:{} direction={} packets={} bytes={} client_mac={} policy_flow_id={} raw_hook={} raw_ifindex={} first_seen_ns={} path_type={:?} conntrack_resolved={}",
                                        delta.key.ip_version,
                                        delta.key.protocol,
                                        flow.client_addr,
                                        flow.client_port,
                                        flow.remote_addr,
                                        flow.remote_port,
                                        flow.direction,
                                        delta.packets,
                                        delta.bytes,
                                        debug_mac,
                                        delta.policy_flow_id.as_deref().unwrap_or("unavailable"),
                                        delta.key.hook,
                                        delta.key.ifindex,
                                        delta.counters.first_seen_ns,
                                        flow.path_type,
                                        conntrack_snapshot.resolve(&delta.key).is_some()
                                    ),
                                );
                            }
                            if !is_controller_transport(&flow, &controller_endpoints) {
                                if delta.policy_flow_id.is_some()
                                    && let Ok(mut aliases) = flow_alias_cache.lock()
                                {
                                    if let Some(policy_flow_id) = delta.policy_flow_id.as_deref() {
                                        let was_partial = aliases.is_partial(policy_flow_id);
                                        if let Err(error) = aliases.observe_with_client(
                                            policy_flow_id,
                                            delta.key.clone(),
                                            resolved_mac.map(|mac| mac.to_string()).as_deref(),
                                            now,
                                        ) {
                                            match error {
                                                FlowAliasError::CapacityFull => {
                                                    policy_flow_cache_full =
                                                        policy_flow_cache_full.saturating_add(1);
                                                    delta.policy_flow_id = None;
                                                }
                                                FlowAliasError::AliasLimitReached => {
                                                    if !was_partial {
                                                        policy_flow_partial_coverage =
                                                            policy_flow_partial_coverage
                                                                .saturating_add(1);
                                                    }
                                                }
                                                FlowAliasError::FlowEnded => {
                                                    delta.policy_flow_id = None;
                                                }
                                            }
                                        }
                                    }
                                    if let Some(id) = delta.policy_flow_id.as_deref() {
                                        let egress_ifindexes = resolve_flow_egress_ifindexes(
                                            &config.interface,
                                            &observation_interfaces,
                                            &network,
                                            flow.path_type,
                                            delta.key.ip_version,
                                            priority_delivery_ifindex,
                                        );
                                        aliases.observe_direction(
                                            id,
                                            &delta.key,
                                            flow.direction,
                                            Some(flow.client_addr),
                                            egress_ifindexes,
                                            conntrack_snapshot.resolve(&delta.key),
                                        );
                                    }
                                }
                                pending_flows.push(telemetry::flow_delta(
                                    &delta,
                                    &flow,
                                    resolved_mac,
                                    boot_epoch_ms,
                                ));
                            }
                        }
                    }
                    if !budget_already_used && conntrack_refresh_budget.attempted {
                        next_sample_conntrack_refresh = now + SAMPLE_CONNTRACK_REFRESH_INTERVAL;
                    }
                    for event in runtime_update.lifecycle_events {
                        if event.state == FlowState::End
                            && let Some(policy_flow_id) = event.policy_flow_id.as_deref()
                            && let Ok(mut aliases) = flow_alias_cache.lock()
                        {
                            aliases.mark_ended(policy_flow_id);
                        }
                        print_lifecycle_event(
                            &event,
                            &network,
                            &mut conntrack_snapshot,
                            &conntrack,
                            &conntrack_stats,
                            &mut conntrack_refresh_budget,
                            log_level,
                        );
                        if event.state != FlowState::Active
                            && let Some(flow) = normalize_with_current_conntrack(
                                &event.key,
                                &network,
                                &mut conntrack_snapshot,
                                &conntrack,
                                &conntrack_stats,
                                &mut conntrack_refresh_budget,
                            )
                        {
                            if matches!(
                                flow.scope,
                                crate::normalization::FlowScope::RouterLocal
                                    | crate::normalization::FlowScope::Ignored
                            ) {
                                continue;
                            }
                            if !is_controller_transport(&flow, &controller_endpoints) {
                                pending_flows.push(telemetry::lifecycle_delta(
                                    &flow,
                                    device_snapshot.get(&flow.client_addr).copied(),
                                    event.key.protocol,
                                    match event.state {
                                        FlowState::Active => WireFlowLifecycle::Active,
                                        FlowState::Idle => WireFlowLifecycle::Idle,
                                        FlowState::End => WireFlowLifecycle::Ended,
                                    },
                                    boot_epoch_ms,
                                    event.first_seen_ns,
                                    telemetry::unix_ms(SystemTime::now()),
                                    event.policy_flow_id.as_deref(),
                                ));
                            }
                        }
                    }
                    last_poll_duration_us = poll_start.elapsed().as_micros() as u64;
                    diagnostics_hub.update_poll(
                        retained_entries,
                        last_poll_duration_us,
                        last_keys_scanned,
                        flows_changed,
                        flows_idle,
                        flows_ended,
                    );
                }
                Err(error) => log_warn(log_level, format_args!("flow map poll failed: {error}")),
            }
            next_poll = now + poll_interval;
        }
        if now >= next_asymmetry_window {
            let asymmetry_transition = asymmetry.evaluate_window();
            match asymmetry_transition {
                AsymmetryTransition::Triggered => {
                    log_warn(log_level, format_args!("{ASYMMETRIC_ROUTING_WARNING}"));
                }
                AsymmetryTransition::Cleared => {
                    log_info(
                        log_level,
                        format_args!(
                            "Asymmetric routing warning cleared: TCP reply packet coverage recovered."
                        ),
                    );
                }
                AsymmetryTransition::Unchanged => {}
            }
            apply_warning_transition(&mut topology_warnings, asymmetry_transition);
            next_asymmetry_window = now + asymmetry_window;
        }
        if now >= next_batch {
            let sent_at = telemetry::unix_ms(SystemTime::now());
            let sample_events = read_indexed_counter(
                &skeleton.maps.sample_counters,
                SAMPLE_COUNTER_SUBMITTED_EVENTS,
            );
            let sampled_flows =
                read_indexed_counter(&skeleton.maps.sample_counters, SAMPLE_COUNTER_SAMPLED_FLOWS);
            let sampled_bytes =
                read_indexed_counter(&skeleton.maps.sample_counters, SAMPLE_COUNTER_SAMPLED_BYTES);
            let sample_drops =
                read_indexed_counter(&skeleton.maps.sample_counters, SAMPLE_COUNTER_SAMPLE_DROPS)
                    + sample_queue.drops().0
                    + pending_sample_events.drops().0;
            diagnostics_hub.update_sampling(
                last_sample_budget_entries,
                sample_events,
                sampled_flows,
                sampled_bytes,
                sample_drops,
            );
            let dns_drops = read_indexed_counter(&skeleton.maps.dns_drop_count, 0);
            diagnostics_hub.update_dns_drops(dns_drops);
            let (sample_queue_items, sample_queue_bytes) = sample_queue.queue_stats();
            diagnostics_hub.update_sample_queue(sample_queue_items, sample_queue_bytes);
            let flow_delta_bytes = pending_flows.bytes();
            let flow_delta_packets = pending_flows.packets();
            let filtered_bytes = std::mem::take(&mut ignored_flow_bytes);
            let filtered_packets = std::mem::take(&mut ignored_flow_packets);
            if filtered_packets != 0 || filtered_bytes != 0 {
                diagnostics_hub.record_crosstalk(filtered_bytes, filtered_packets);
            }
            let interface_health = interface_counter.observe(
                flow_delta_bytes.saturating_add(filtered_bytes),
                flow_delta_packets.saturating_add(filtered_packets),
            );
            let dns = dns_observations
                .lock()
                .map(|mut pending| std::mem::take(&mut *pending))
                .unwrap_or_default();
            let discovery = discovery_observations
                .lock()
                .map(|mut pending| std::mem::take(&mut *pending))
                .unwrap_or_default();
            let batch = TelemetryBatch {
                sent_at,
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                protocol_version: PROTOCOL_VERSION,
                dns_observations: dns,
                device_discovery_observations: discovery,
                device_observations: devices
                    .lock()
                    .map(|devices| {
                        devices
                            .take_telemetry_snapshot()
                            .into_iter()
                            .map(telemetry::device)
                            .collect()
                    })
                    .unwrap_or_default(),
                health: Some(AgentHealth {
                    observed_at_unix_ms: sent_at,
                    uptime_seconds: started.elapsed().as_secs(),
                    dropped_batches: telemetry_queue.dropped_batches(),
                    dns_dropped_events: dns_drops,
                    tracked_flows: u64::try_from(flow_runtime.len()).unwrap_or(u64::MAX),
                    kernel_version: kernel_version.clone(),
                    openwrt_version: openwrt_version.clone(),
                    hardware_flow_offload: offload_status as i32,
                    protocol_probe_dropped_events: 0,
                    sampled_flows,
                    sampled_bytes,
                    dropped_samples: sample_drops,
                    dropped_sample_bytes: read_indexed_counter(
                        &skeleton.maps.sample_counters,
                        SAMPLE_COUNTER_DROPPED_SAMPLE_BYTES,
                    ) + sample_queue.drops().1
                        + pending_sample_events.drops().1,
                    sample_config: Some(netqmon_protocol::v1::SampleConfig {
                        enabled: config.sample_enabled,
                        max_bytes_per_flow: u32::try_from(config.sample_max_bytes_per_flow)
                            .unwrap_or(4096),
                        max_packets_per_direction: u32::from(
                            config.sample_max_packets_per_direction,
                        ),
                        max_bytes_per_packet: u32::try_from(config.sample_max_bytes_per_packet)
                            .unwrap_or(1024),
                    }),
                    capture_interface: interface.clone(),
                    capture_interfaces: config.interfaces.clone(),
                    interface_rx_bytes: interface_health
                        .snapshot
                        .as_ref()
                        .map_or(0, |snapshot| snapshot.rx_bytes),
                    interface_tx_bytes: interface_health
                        .snapshot
                        .as_ref()
                        .map_or(0, |snapshot| snapshot.tx_bytes),
                    interface_rx_packets: interface_health
                        .snapshot
                        .as_ref()
                        .map_or(0, |snapshot| snapshot.rx_packets),
                    interface_tx_packets: interface_health
                        .snapshot
                        .as_ref()
                        .map_or(0, |snapshot| snapshot.tx_packets),
                    interface_delta_bytes: interface_health.delta_bytes,
                    interface_delta_packets: interface_health.delta_packets,
                    flow_delta_bytes,
                    flow_delta_packets,
                    interface_counter_sanity: interface_health.status as i32,
                    topology: Some(topology_summary(
                        &network,
                        active_backend,
                        config.attach_order,
                        &topology_warnings,
                    )),
                    policy_flow_cache_full,
                    policy_flow_partial_coverage,
                    public_address: public_address.current(),
                }),
                ..TelemetryBatch::default()
            };
            for queued in
                telemetry::split_report_cycle(batch, pending_flows.take_batches(), batch_byte_limit)
            {
                telemetry_queue.submit(queued);
            }
            next_batch = now + batch_interval;
        }
        let next_wakeup = next_poll.min(next_batch).min(next_interface_reconcile);
        let wait_timeout =
            SHUTDOWN_POLL_INTERVAL.min(next_wakeup.saturating_duration_since(Instant::now()));
        if !wait_timeout.is_zero() {
            if wait_timeout < Duration::from_millis(1) {
                // `libbpf-rs` truncates `Duration` to whole milliseconds; avoid
                // calling non-blocking `ring_buffer__poll(..., 0)` in a tight spin.
                thread::sleep(wait_timeout);
            } else if let Err(error) = ring_buffer.poll(wait_timeout)
                && error.kind() != ErrorKind::Interrupted
            {
                log_warn(log_level, format_args!("ring buffer poll failed: {error}"));
                thread::sleep(wait_timeout);
            }
        }
    }

    policy_receiver.stop();
    #[cfg(feature = "qos-client-priority")]
    let priority_shutdown_error = qos_priority_runtime.as_ref().and_then(|runtime| {
        runtime
            .lock()
            .map_err(|_| "QoS priority runtime lock poisoned".to_owned())
            .and_then(|mut runtime| {
                runtime
                    .shutdown(&skeleton.maps.observed_ifindexes)
                    .map_err(|error| format!("{error:#}"))
            })
            .err()
    });
    #[cfg(all(feature = "qos-client-priority", feature = "qos-client-path-probe"))]
    if let Some(probe) = &qos_path_probe {
        priority_maps
            .lock()
            .map_err(|_| AgentError::Runtime("QoS priority map lock poisoned".to_owned()))?
            .idle_snapshot()
            .and_then(|evidence| probe.record_final_priority_maps(&evidence))
            .map_err(|error| {
                AgentError::Runtime(format!("QoS idle map final evidence: {error:#}"))
            })?;
    }
    #[cfg(feature = "qos-client-path-probe")]
    drop(qos_path_probe);
    #[cfg(feature = "qos-compatibility-poc")]
    drop(qos_poc);
    for hook in &mut hooks {
        hook.detach()
            .map_err(|error| AgentError::Runtime(error.to_string()))?;
    }
    log_info(
        log_level,
        format_args!(
            "detached {active_backend} {} from {observation_names} (configured {interface})",
            hook_description(attach_ingress, attach_egress, hooks.len())
        ),
    );
    drop(ring_buffer);
    if let Ok(queue) = Arc::try_unwrap(sample_queue) {
        queue.stop();
    }
    telemetry_queue.stop();
    if let Some(worker) = quality_worker {
        let _ = worker.join();
    }
    #[cfg(feature = "qos-client-priority")]
    if let Some(error) = priority_shutdown_error {
        return Err(AgentError::Runtime(format!(
            "QoS priority cleanup incomplete: {error}"
        )));
    }
    Ok(())
}

fn observation_hooks() -> (bool, bool) {
    (true, true)
}

fn is_l3_link_type(kind: &str) -> bool {
    // ARPHRD_PPP (512) covers PPP / PPPoE L3 devices;
    // ARPHRD_NONE (65534) covers TUN and WireGuard RAW IP interfaces.
    matches!(kind.trim(), "512" | "65534")
}

fn publish_l3_ifindices<M: MapCore>(map: &M, targets: &[(String, i32)]) -> Result<(), AgentError> {
    for (name, ifindex) in targets {
        let path = Path::new("/sys/class/net").join(name).join("type");
        let kind = fs::read_to_string(&path).map_err(|error| {
            AgentError::MissingInterface(format!("could not read link type for {name}: {error}"))
        })?;
        if !is_l3_link_type(&kind) {
            continue;
        }
        let key = u32::try_from(*ifindex)
            .map_err(|_| AgentError::Runtime("interface index overflow".to_owned()))?
            .to_ne_bytes();
        map.update(&key, &[1], MapFlags::ANY).map_err(|error| {
            AgentError::Runtime(format!("could not mark {name} as L3: {error}"))
        })?;
    }
    Ok(())
}

fn merge_bridge_observation_interfaces(
    configured: &[(String, i32)],
    members: Vec<(String, i32)>,
    include_bridge_master: bool,
) -> Vec<(String, i32)> {
    let mut targets = members;
    if include_bridge_master {
        targets.extend_from_slice(configured);
    } else if configured.len() > 1 {
        targets.extend_from_slice(&configured[1..]);
    }
    targets.sort_by(|left, right| left.0.cmp(&right.0));
    targets.dedup_by(|left, right| left.1 == right.1);
    targets
}

fn resolve_observation_interfaces(
    configured: &[(String, i32)],
    capture_is_bridge: bool,
) -> Result<Vec<(String, i32)>, AgentError> {
    if !capture_is_bridge {
        return Ok(configured.to_vec());
    }
    // QoS queues and client MACs live on actual bridge ports, including on a
    // routed LAN. Keep the bridge master in the observation set as well so
    // Legacy download HTB on the bridge master and egress_ifindexes resolution
    // work, while BPF marks the bridge master policy-only to preserve NQM-001.
    let primary = &configured[0].0;
    let directory = Path::new("/sys/class/net").join(primary).join("brif");
    let mut members = fs::read_dir(&directory)
        .map_err(|error| {
            AgentError::MissingInterface(format!(
                "could not enumerate bridge members for {primary:?} ({error})"
            ))
        })?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    members.sort();
    if members.is_empty() {
        return Err(AgentError::MissingInterface(format!(
            "one-arm bridge {primary:?} has no member interfaces"
        )));
    }
    let resolved_members = members
        .into_iter()
        .map(|name| resolve_interface(&name).map(|ifindex| (name, ifindex)))
        .collect::<Result<Vec<_>, _>>()?;
    let include_bridge_master = !(cfg!(feature = "qos-compatibility-poc")
        && std::env::var_os("NETQMON_QOS_POC_CONFIG").is_some());
    Ok(merge_bridge_observation_interfaces(
        configured,
        resolved_members,
        include_bridge_master,
    ))
}

fn compute_observed_ifindex_entries(
    configured: &[String],
    targets: &[(String, i32)],
    capture_is_bridge: bool,
) -> BTreeMap<u32, u8> {
    let mut entries = BTreeMap::new();
    for ifindex in compute_observed_ingress_ifindices(configured, targets) {
        if let Ok(key) = u32::try_from(ifindex) {
            entries.insert(key, OBSERVED_IFINDEX_NORMAL);
        }
    }
    if capture_is_bridge
        && let Some(primary) = configured.first()
        && let Some((_, bridge_ifindex)) = targets.iter().find(|(name, _)| name == primary)
        && let Ok(key) = u32::try_from(*bridge_ifindex)
    {
        // Bridge members are observed directly; mark the bridge master as
        // policy-only in BPF so forwarded packets are never double-counted.
        entries.insert(key, OBSERVED_IFINDEX_BRIDGE_MASTER);
    }
    entries
}

fn reconcile_observed_ifindex_diff(
    previous: &BTreeMap<u32, u8>,
    next: &BTreeMap<u32, u8>,
) -> (Vec<u32>, Vec<(u32, u8)>) {
    let stale = previous
        .keys()
        .filter(|key| !next.contains_key(*key))
        .copied()
        .collect();
    let upserts = next.iter().map(|(&key, &kind)| (key, kind)).collect();
    (stale, upserts)
}

fn resolve_flow_egress_ifindexes(
    primary_interface: &str,
    observation_interfaces: &[(String, i32)],
    network: &crate::normalization::NetworkContext,
    path_type: crate::normalization::PathType,
    ip_version: u8,
    priority_delivery_ifindex: Option<i32>,
) -> Option<(u32, u32)> {
    let download = priority_delivery_ifindex.or_else(|| {
        observation_interfaces
            .iter()
            .find(|(name, _)| name == primary_interface)
            .map(|(_, ifindex)| *ifindex)
    })?;
    let download = u32::try_from(download).ok()?;
    if priority_delivery_ifindex.is_some() {
        return Some((download, download));
    }
    if path_type == crate::normalization::PathType::Forwarded
        && let Some(upload) = network
            .snapshot
            .routes
            .iter()
            .find(|route| {
                route.destination.prefix_length == 0
                    && route.destination.network.is_ipv4() == (ip_version == 4)
            })
            .and_then(|route| {
                observation_interfaces
                    .iter()
                    .find(|(name, _)| name == &route.interface)
                    .and_then(|(_, ifindex)| u32::try_from(*ifindex).ok())
            })
    {
        return Some((upload, download));
    }
    Some((download, download))
}

fn compute_observed_ingress_ifindices(
    configured: &[String],
    targets: &[(String, i32)],
) -> Vec<i32> {
    let mut ifindices = targets
        .iter()
        .map(|(_, ifindex)| *ifindex)
        .collect::<Vec<_>>();
    for interface in configured {
        // A routed bridge packet can acquire the bridge's skb_iif after its
        // member ingress was sampled. One-arm capture observes members, but
        // must also recognize their configured bridge at the egress dedup
        // guard; otherwise conntrack normalizes both observations to the
        // same client Flow and doubles its bytes.
        if let Ok(ifindex) = resolve_interface(interface) {
            ifindices.push(ifindex);
        }
        let directory = Path::new("/sys/class/net").join(interface).join("brif");
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && let Ok(ifindex) = resolve_interface(name)
            {
                ifindices.push(ifindex);
            }
        }
    }
    ifindices.sort_unstable();
    ifindices.dedup();
    ifindices
}

fn hook_description(ingress: bool, egress: bool, target_count: usize) -> &'static str {
    match (ingress, egress, target_count) {
        (true, true, _) => "ingress and egress hooks",
        (true, false, 1) => "ingress hook",
        (true, false, _) => "ingress hooks",
        (false, true, 1) => "egress hook",
        (false, true, _) => "egress hooks",
        (false, false, _) => "no hooks",
    }
}

fn topology_summary(
    network: &TopologyContext,
    backend: tc::ActiveBackend,
    order: AttachOrder,
    warnings: &[String],
) -> TopologySummary {
    let snapshot = &network.snapshot;
    let upstream_gateway = snapshot
        .routes
        .iter()
        .find(|route| {
            (route.destination.prefix_length == 0
                || route.interface
                    == network
                        .snapshot
                        .interfaces
                        .iter()
                        .find(|i| i.name == snapshot.mode.to_string())
                        .map_or("", |_| ""))
                && route.gateway.is_some()
        })
        .or_else(|| snapshot.routes.iter().find(|route| route.gateway.is_some()))
        .and_then(|route| route.gateway)
        .map_or_else(String::new, |address| address.to_string());
    TopologySummary {
        topology_mode: snapshot.mode.to_string(),
        agent_addresses: snapshot
            .local_addresses
            .iter()
            .map(ToString::to_string)
            .collect(),
        upstream_gateway,
        segments: snapshot
            .segments
            .iter()
            .map(|segment| WireTopologySegment {
                subnet: segment.subnet.to_string(),
                interface: segment.interface.clone().unwrap_or_default(),
                role: segment.role.to_string(),
                confidence: u32::from(segment.confidence),
            })
            .collect(),
        nat_status: snapshot.nat.to_string(),
        attach_backend: backend.to_string(),
        attach_order: match backend {
            tc::ActiveBackend::Tcx => match order.tcx_order {
                TcxOrder::First => "first".to_owned(),
                TcxOrder::Last => "last".to_owned(),
            },
            tc::ActiveBackend::Netlink => {
                format!(
                    "priority {} / handle 0x{:x}",
                    order.tc_priority, order.tc_handle
                )
            }
        },
        ipv4_coverage: coverage(snapshot.ipv4_forwarding, snapshot.ipv4_default_route).to_owned(),
        ipv6_coverage: coverage(snapshot.ipv6_forwarding, snapshot.ipv6_default_route).to_owned(),
        icmp_redirect: optional_status(snapshot.icmp_redirects).to_owned(),
        software_flow_offload: wire_offload(snapshot.flow_offloading) as i32,
        hardware_flow_offload: wire_offload(snapshot.flow_offloading_hw) as i32,
        topology_warnings: warnings.to_vec(),
        confidence: u32::from(snapshot.confidence),
    }
}

fn coverage(forwarding: bool, default_route: bool) -> &'static str {
    match (forwarding, default_route) {
        (true, true) => "full",
        (true, false) | (false, true) => "partial",
        (false, false) => "none",
    }
}

fn optional_status(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    }
}

fn wire_offload(value: Option<bool>) -> OffloadStatus {
    match value {
        Some(true) => OffloadStatus::Enabled,
        Some(false) => OffloadStatus::Disabled,
        None => OffloadStatus::Unspecified,
    }
}

fn session_boot_id() -> String {
    let boot_id = read_trimmed("/proc/sys/kernel/random/boot_id");
    let started_at = telemetry::unix_ms(SystemTime::now());
    format!("{boot_id}-{started_at}")
}

fn is_controller_transport(
    flow: &NormalizedFlow,
    controller_endpoints: &[std::net::SocketAddr],
) -> bool {
    controller_endpoints.iter().any(|endpoint| {
        (flow.client_addr == endpoint.ip() && flow.client_port == endpoint.port())
            || (flow.remote_addr == endpoint.ip() && flow.remote_port == endpoint.port())
    })
}

fn boot_epoch_ms() -> u64 {
    telemetry::unix_ms(SystemTime::now()).saturating_sub(monotonic_ns() / 1_000_000)
}

pub(crate) fn monotonic_ns() -> u64 {
    // Same clock as bpf_ktime_get_ns; NTP adjustments must not reset active budgets.
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC)
        .map(|time| {
            u64::try_from(time.tv_sec())
                .unwrap_or(0)
                .saturating_mul(1_000_000_000)
                + u64::try_from(time.tv_nsec()).unwrap_or(0)
        })
        .unwrap_or(0)
}

fn read_trimmed(path: &str) -> String {
    fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

fn hardware_flow_offload_status_with_config(
    config: &crate::config::PlatformConfig,
) -> OffloadStatus {
    match crate::platform::detect_offload_only(config).hardware {
        Some(true) => OffloadStatus::Enabled,
        Some(false) => OffloadStatus::Disabled,
        None => OffloadStatus::Unspecified,
    }
}

fn log_enabled(configured: LogLevel, level: LogLevel) -> bool {
    level <= configured
}

fn log_warn(configured: LogLevel, args: std::fmt::Arguments<'_>) {
    if log_enabled(configured, LogLevel::Warn) {
        eprintln!("{args}");
    }
}

fn log_info(configured: LogLevel, args: std::fmt::Arguments<'_>) {
    if log_enabled(configured, LogLevel::Info) {
        println!("{args}");
    }
}

fn log_debug(configured: LogLevel, args: std::fmt::Arguments<'_>) {
    if log_enabled(configured, LogLevel::Debug) {
        println!("{args}");
    }
}

fn refresh_neighbors(
    cache: &mut DeviceObservationCache,
    ifindex: u32,
    network: &TopologyContext,
    log_level: LogLevel,
) {
    let observed_at = SystemTime::now();
    match neighbor::discover(ifindex) {
        Ok(entries) => {
            for entry in entries {
                if network.is_excluded_device_address(entry.ip) {
                    continue;
                }
                cache.observe(entry.mac, Some(entry.ip), None, None, observed_at);
            }
        }
        Err(error) => log_warn(log_level, format_args!("{error}")),
    }
}

fn refresh_dhcp_leases(
    cache: &mut DeviceObservationCache,
    network: &TopologyContext,
    config: &AgentConfig,
    platform_kind: crate::platform::PlatformKind,
    log_level: LogLevel,
) {
    let DhcpLeaseSource::File { path, format, .. } = discover_lease_source(config, platform_kind)
    else {
        return;
    };
    match read_leases_with_format(&path, format) {
        Ok(leases) => {
            let leases = leases
                .into_iter()
                .filter(|lease| !network.is_excluded_device_address(lease.ip))
                .collect::<Vec<_>>();
            cache.observe_leases(&leases, SystemTime::now());
        }
        Err(crate::dhcp::DhcpLeaseReadError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => log_warn(
            log_level,
            format_args!("DHCP lease discovery failed ({}): {error}", path.display()),
        ),
    }
}

fn log_device_snapshot(cache: &DeviceObservationCache, log_level: LogLevel) {
    if !log_enabled(log_level, LogLevel::Debug) {
        return;
    }
    for observation in cache.snapshot() {
        let last_seen_ms = observation
            .last_seen
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_millis());
        log_debug(
            log_level,
            format_args!(
                "device observation mac={} ip={} hostname={} last_seen={}",
                observation.mac,
                observation.ip,
                observation.hostname.as_deref().unwrap_or("-"),
                last_seen_ms
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn process_pending_sample_events(
    mut received: VecDeque<Vec<u8>>,
    deferred: &mut VecDeque<Vec<u8>>,
    event_buffer: &PendingSampleEvents,
    sender: &SampleQueue,
    network: &crate::normalization::NetworkContext,
    conntrack: &SharedConntrack,
    stats: &ConntrackStats,
    excluded: &[std::net::SocketAddr],
    boot_epoch_ms: u64,
    policy_flow_boot_id: &str,
    policy_ids_enabled: bool,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    devices: &Mutex<DeviceObservationCache>,
    primary_interface: &str,
    observation_interfaces: &[(String, i32)],
    priority_delivery_snapshot: Option<&(BTreeMap<String, i32>, Option<i32>)>,
    policy_flow_cache_full: &mut u64,
    policy_flow_partial_coverage: &mut u64,
    now: Instant,
    next_refresh: &mut Instant,
    refreshed_this_iteration: &mut bool,
) {
    if received.is_empty() && deferred.is_empty() {
        return;
    }
    let device_snapshot = if policy_ids_enabled {
        devices
            .lock()
            .map(|devices| devices.resolver_snapshot())
            .unwrap_or_default()
    } else {
        Arc::new(std::collections::HashMap::new())
    };
    let current = conntrack
        .read()
        .map(|value| Arc::clone(&value))
        .unwrap_or_default();

    while let Some(bytes) = received.pop_front() {
        if sample_needs_conntrack_refresh(&bytes, network, &current) {
            event_buffer.defer(deferred, bytes);
        } else {
            decode_and_submit_sample(
                &bytes,
                sender,
                network,
                excluded,
                boot_epoch_ms,
                policy_flow_boot_id,
                policy_ids_enabled,
                &current,
                flow_alias_cache,
                &device_snapshot,
                primary_interface,
                observation_interfaces,
                priority_delivery_snapshot,
                policy_flow_cache_full,
                policy_flow_partial_coverage,
                now,
            );
        }
    }

    if deferred.is_empty() {
        return;
    }

    let refreshed = if *refreshed_this_iteration {
        current
    } else if now >= *next_refresh {
        let refresh_started = Instant::now();
        let refreshed = Arc::new(ConntrackContext::discover());
        let resolved = deferred.iter().any(|bytes| {
            sample_event_key(bytes).is_some_and(|key| refreshed.resolve(&key).is_some())
        });
        stats.record_refresh(
            resolved,
            refreshed.len(),
            refresh_started.elapsed().as_micros() as u64,
        );
        if let Ok(mut current) = conntrack.write() {
            *current = Arc::clone(&refreshed);
        }
        *refreshed_this_iteration = true;
        *next_refresh = now + SAMPLE_CONNTRACK_REFRESH_INTERVAL;
        refreshed
    } else {
        return;
    };

    while let Some(bytes) = deferred.pop_front() {
        decode_and_submit_sample(
            &bytes,
            sender,
            network,
            excluded,
            boot_epoch_ms,
            policy_flow_boot_id,
            policy_ids_enabled,
            &refreshed,
            flow_alias_cache,
            &device_snapshot,
            primary_interface,
            observation_interfaces,
            priority_delivery_snapshot,
            policy_flow_cache_full,
            policy_flow_partial_coverage,
            now,
        );
    }
}

fn sample_event_key(bytes: &[u8]) -> Option<FlowKey> {
    FlowKey::try_from(bytes.get(..crate::flow::FLOW_KEY_SIZE)?).ok()
}

fn sample_needs_conntrack_refresh(
    bytes: &[u8],
    network: &crate::normalization::NetworkContext,
    conntrack: &ConntrackContext,
) -> bool {
    let Some(key) = sample_event_key(bytes) else {
        return false;
    };
    normalize_with_resolution(&key, network, conntrack).is_some_and(|(flow, resolved)| {
        flow.scope == crate::normalization::FlowScope::RouterLocal && !resolved
    })
}

#[allow(clippy::too_many_arguments)]
fn register_sample_flow_alias(
    sample: &mut netqmon_protocol::v1::FlowSample,
    key: &FlowKey,
    network: &crate::normalization::NetworkContext,
    conntrack: &ConntrackContext,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    device_snapshot: &std::collections::HashMap<std::net::IpAddr, crate::identity::MacAddress>,
    primary_interface: &str,
    observation_interfaces: &[(String, i32)],
    priority_delivery_snapshot: Option<&(BTreeMap<String, i32>, Option<i32>)>,
    policy_flow_cache_full: &mut u64,
    policy_flow_partial_coverage: &mut u64,
    now: Instant,
) {
    if sample.policy_flow_id.is_empty() {
        return;
    }
    let Some(flow) = crate::normalization::normalize(key, network, conntrack) else {
        return;
    };
    let resolved_mac = device_snapshot.get(&flow.client_addr).copied();
    let client_mac = resolved_mac.map(|mac| mac.to_string());
    let priority_delivery_ifindex = priority_delivery_snapshot.and_then(|(map, fallback)| {
        client_mac
            .as_deref()
            .and_then(|mac| map.get(mac).copied())
            .or(*fallback)
    });
    let Ok(mut aliases) = flow_alias_cache.lock() else {
        return;
    };
    let was_partial = aliases.is_partial(&sample.policy_flow_id);
    if let Err(error) = aliases.observe_with_client(
        &sample.policy_flow_id,
        key.clone(),
        client_mac.as_deref(),
        now,
    ) {
        match error {
            FlowAliasError::CapacityFull => {
                *policy_flow_cache_full = policy_flow_cache_full.saturating_add(1);
                sample.policy_flow_id.clear();
                return;
            }
            FlowAliasError::AliasLimitReached => {
                if !was_partial {
                    *policy_flow_partial_coverage = policy_flow_partial_coverage.saturating_add(1);
                }
            }
            FlowAliasError::FlowEnded => {
                sample.policy_flow_id.clear();
                return;
            }
        }
    }
    let egress_ifindexes = resolve_flow_egress_ifindexes(
        primary_interface,
        observation_interfaces,
        network,
        flow.path_type,
        key.ip_version,
        priority_delivery_ifindex,
    );
    aliases.observe_direction(
        &sample.policy_flow_id,
        key,
        flow.direction,
        Some(flow.client_addr),
        egress_ifindexes,
        conntrack.resolve(key),
    );
}

#[allow(clippy::too_many_arguments)]
fn decode_and_submit_sample(
    bytes: &[u8],
    sender: &SampleQueue,
    network: &crate::normalization::NetworkContext,
    excluded: &[std::net::SocketAddr],
    boot_epoch_ms: u64,
    policy_flow_boot_id: &str,
    policy_ids_enabled: bool,
    conntrack: &ConntrackContext,
    flow_alias_cache: &Mutex<PolicyFlowAliasCache>,
    device_snapshot: &std::collections::HashMap<std::net::IpAddr, crate::identity::MacAddress>,
    primary_interface: &str,
    observation_interfaces: &[(String, i32)],
    priority_delivery_snapshot: Option<&(BTreeMap<String, i32>, Option<i32>)>,
    policy_flow_cache_full: &mut u64,
    policy_flow_partial_coverage: &mut u64,
    now: Instant,
) {
    if let Some(mut sample) = sample::decode_sample(
        bytes,
        network,
        boot_epoch_ms,
        true,
        excluded,
        conntrack,
        policy_flow_boot_id,
        policy_ids_enabled,
    ) {
        if policy_ids_enabled && let Some(key) = sample_event_key(bytes) {
            register_sample_flow_alias(
                &mut sample,
                &key,
                network,
                conntrack,
                flow_alias_cache,
                device_snapshot,
                primary_interface,
                observation_interfaces,
                priority_delivery_snapshot,
                policy_flow_cache_full,
                policy_flow_partial_coverage,
                now,
            );
        }
        sender.submit(sample);
    }
}

fn sample_event_captured_length(bytes: &[u8]) -> u64 {
    bytes
        .get(72..76)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_ne_bytes)
        .map(u64::from)
        .unwrap_or(0)
}

fn print_lifecycle_event(
    event: &FlowLifecycleEvent,
    network: &crate::normalization::NetworkContext,
    conntrack_snapshot: &mut Arc<ConntrackContext>,
    conntrack: &SharedConntrack,
    stats: &ConntrackStats,
    refresh_budget: &mut ConntrackRefreshBudget,
    log_level: LogLevel,
) {
    if !log_enabled(log_level, LogLevel::Debug) {
        return;
    }
    if let Some(flow) = normalize_with_current_conntrack(
        &event.key,
        network,
        conntrack_snapshot,
        conntrack,
        stats,
        refresh_budget,
    ) {
        log_debug(
            log_level,
            format_args!(
                "flow lifecycle state={} protocol={} first_seen_ns={} hook={} ifindex={} client={}:{} remote={}:{} direction={}",
                event.state,
                event.key.protocol,
                event.first_seen_ns,
                event.key.hook,
                event.key.ifindex,
                flow.client_addr,
                flow.client_port,
                flow.remote_addr,
                flow.remote_port,
                flow.direction
            ),
        );
    }
}

#[derive(Debug, Default)]
struct ConntrackRefreshBudget {
    attempted: bool,
}

impl ConntrackRefreshBudget {
    fn claim(&mut self) -> bool {
        if self.attempted {
            return false;
        }
        self.attempted = true;
        true
    }
}

fn normalize_with_current_conntrack(
    key: &FlowKey,
    network: &crate::normalization::NetworkContext,
    current: &mut Arc<ConntrackContext>,
    conntrack: &SharedConntrack,
    stats: &ConntrackStats,
    refresh_budget: &mut ConntrackRefreshBudget,
) -> Option<NormalizedFlow> {
    let (flow, resolved) = normalize_with_resolution(key, network, current)?;
    if flow.scope != crate::normalization::FlowScope::RouterLocal || resolved {
        if resolved {
            stats.record_hit();
        } else {
            stats.record_miss();
        }
        return Some(flow);
    }

    if !refresh_budget.claim() {
        return Some(flow);
    }

    // A reply can be captured before DNAT restores the original client, and a
    // transparent proxy reply is emitted with its translated local tuple. The
    // first eBPF poll can beat the periodic conntrack refresh and would
    // otherwise discard that delta as router-local.
    // Refresh only once per poll for unresolved, router-local-looking tuples.
    // A failed resolution must not turn every such flow into a synchronous
    // full-table conntrack scan.
    let refresh_started = Instant::now();
    let refreshed = Arc::new(ConntrackContext::discover());
    let (flow, resolved) = normalize_with_resolution(key, network, &refreshed)?;
    stats.record_refresh(
        resolved,
        refreshed.len(),
        refresh_started.elapsed().as_micros() as u64,
    );
    *current = Arc::clone(&refreshed);
    if let Ok(mut shared) = conntrack.write() {
        *shared = refreshed;
    }
    Some(flow)
}

fn current_conntrack_snapshot(conntrack: &SharedConntrack) -> Arc<ConntrackContext> {
    conntrack
        .read()
        .map(|current| Arc::clone(&current))
        .unwrap_or_default()
}

struct FlowMapSnapshot {
    flows: Vec<(FlowKey, FlowCounters)>,
    retained_entries: u64,
    keys_scanned: u64,
}

/// Incremental sampler-budget GC state.
///
/// The budget map is intentionally not an LRU map: evicting an active budget
/// would allow a flow to be sampled again.  A full map walk every 30 seconds
/// therefore has to be bounded.  The cursor is a stable key left in the map;
/// stale entries are deleted only after their successor has been read, so a
/// deletion cannot restart `BPF_MAP_GET_NEXT_KEY` from the beginning.
#[derive(Default)]
struct SampleBudgetGc {
    cursor: Option<Vec<u8>>,
    cycle_entries: u64,
    last_entries: u64,
}

impl SampleBudgetGc {
    fn run<M: MapCore + ?Sized>(
        &mut self,
        map: &M,
        now_ns: u64,
        tcp_idle_timeout_seconds: u64,
        udp_idle_timeout_seconds: u64,
    ) -> u64 {
        let key_size = map.key_size() as usize;
        let value_size = map.value_size() as usize;
        if key_size == 0 || value_size < 16 {
            self.cursor = None;
            self.cycle_entries = 0;
            self.last_entries = 0;
            return 0;
        }

        if let Some(cursor) = self.cursor.as_deref()
            && !map
                .lookup_into(cursor, &mut vec![0; value_size], MapFlags::ANY)
                .unwrap_or(false)
        {
            self.cursor = None;
        }
        if self.cursor.is_none() {
            self.cycle_entries = 0;
        }

        let mut value = vec![0_u8; value_size];
        let mut current = match next_map_key(map, self.cursor.as_deref(), key_size) {
            Ok(Some(key)) => key,
            Ok(None) => {
                self.cursor = None;
                self.last_entries = self.cycle_entries;
                self.cycle_entries = 0;
                return self.last_entries;
            }
            Err(_) => return self.last_entries,
        };
        let mut scanned = 0_usize;
        let mut last_live = self.cursor.clone();

        loop {
            let successor = next_map_key(map, Some(&current), key_size);
            let found = map
                .lookup_into(&current, &mut value, MapFlags::ANY)
                .unwrap_or(false);
            if found {
                let last_seen_ns =
                    u64::from_ne_bytes(value[8..16].try_into().expect("fixed slice"));
                let timeout_seconds = if current.get(1) == Some(&6) {
                    tcp_idle_timeout_seconds
                } else {
                    udp_idle_timeout_seconds
                };
                let stale = now_ns.saturating_sub(last_seen_ns)
                    > timeout_seconds.saturating_mul(1_000_000_000);
                if stale {
                    let _ = map.delete(&current);
                } else {
                    self.cycle_entries = self.cycle_entries.saturating_add(1);
                    last_live = Some(current.clone());
                }
            }
            scanned += 1;

            match successor {
                Ok(Some(next)) if scanned < SAMPLE_BUDGET_GC_MAX_ENTRIES => current = next,
                Ok(Some(_)) => {
                    self.cursor = last_live;
                    break;
                }
                Ok(None) => {
                    self.cursor = None;
                    self.last_entries = self.cycle_entries;
                    self.cycle_entries = 0;
                    break;
                }
                Err(_) => {
                    self.cursor = last_live;
                    break;
                }
            }
        }
        self.last_entries
    }
}

#[allow(unsafe_code)]
pub(crate) fn next_map_key<M: MapCore + ?Sized>(
    map: &M,
    previous: Option<&[u8]>,
    key_size: usize,
) -> Result<Option<Vec<u8>>, libbpf_rs::Error> {
    let mut next = vec![0_u8; key_size];
    let previous_ptr = previous.map_or(std::ptr::null(), |key| key.as_ptr());
    // SAFETY: all pointers reference buffers valid for the duration of the
    // syscall, and the map fd is borrowed from the live MapCore object.
    let ret = unsafe {
        libbpf_rs::libbpf_sys::bpf_map_get_next_key(
            map.as_fd().as_raw_fd(),
            previous_ptr.cast(),
            next.as_mut_ptr().cast(),
        )
    };
    if ret == 0 {
        Ok(Some(next))
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(libbpf_rs::Error::from(error))
        }
    }
}

#[allow(unsafe_code)]
fn read_flow_map<M>(
    map: &M,
    now_ns: u64,
    tcp_idle_timeout_seconds: u64,
    udp_idle_timeout_seconds: u64,
) -> Result<FlowMapSnapshot, libbpf_rs::Error>
where
    M: MapCore + ?Sized,
{
    const BATCH_SIZE: u32 = 512;
    // Keep one batch of raw keys/values and reuse it for every syscall.  The
    // public libbpf-rs iterator allocates a Vec for each yielded pair, which
    // becomes visible on devices with thousands of active flows.
    let key_size = map.key_size() as usize;
    let batch_key_size = if map.map_type().is_hash_map() {
        key_size.max(4)
    } else {
        key_size
    };
    let value_size = map.value_size() as usize;
    let mut batch_keys = vec![0_u8; batch_key_size * BATCH_SIZE as usize];
    let mut batch_values = vec![0_u8; value_size * BATCH_SIZE as usize];
    let mut batch_next = vec![0_u8; batch_key_size];
    let mut batch_previous = vec![0_u8; batch_key_size];
    let mut has_previous = false;
    let batch_options = libbpf_rs::libbpf_sys::bpf_map_batch_opts {
        sz: size_of::<libbpf_rs::libbpf_sys::bpf_map_batch_opts>() as _,
        elem_flags: MapFlags::ANY.bits(),
        flags: MapFlags::ANY.bits(),
        ..Default::default()
    };
    let mut snapshot = Vec::with_capacity(BATCH_SIZE as usize);
    let mut keys_scanned = 0_u64;
    let mut retained_entries = 0_u64;
    let mut batch_supported = true;
    loop {
        let mut count = BATCH_SIZE;
        // SAFETY: the key/value buffers are sized for BATCH_SIZE records and
        // the batch options describe the same map operation.
        let ret = unsafe {
            libbpf_rs::libbpf_sys::bpf_map_lookup_batch(
                map.as_fd().as_raw_fd(),
                if has_previous {
                    batch_previous.as_mut_ptr().cast()
                } else {
                    std::ptr::null_mut()
                },
                batch_next.as_mut_ptr().cast(),
                batch_keys.as_mut_ptr().cast(),
                batch_values.as_mut_ptr().cast(),
                &mut count,
                &batch_options,
            )
        };
        let batch_error = if ret != 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        if let Some(error) = &batch_error
            && error.kind() != std::io::ErrorKind::NotFound
        {
            // Older kernels and map implementations reject lookup_batch;
            // retain the key-iterator fallback below.
            batch_supported = false;
            break;
        }
        if count == 0 {
            break;
        }
        has_previous = true;
        batch_previous.copy_from_slice(&batch_next);
        for index in 0..count as usize {
            let key_start = index * batch_key_size;
            let value_start = index * value_size;
            keys_scanned = keys_scanned.saturating_add(1);
            process_flow_entry(
                map,
                &batch_keys[key_start..key_start + key_size],
                &batch_values[value_start..value_start + value_size],
                now_ns,
                tcp_idle_timeout_seconds,
                udp_idle_timeout_seconds,
                &mut snapshot,
                &mut retained_entries,
            );
        }
        if batch_error.is_some() {
            break;
        }
    }
    if !batch_supported {
        // Materialize keys before deleting stale entries. Deleting the current
        // key during BPF_MAP_GET_NEXT_KEY can restart traversal.
        let keys: Vec<Vec<u8>> = map.keys().collect();
        let mut value = vec![0_u8; map.value_size() as usize];
        for key in keys {
            keys_scanned = keys_scanned.saturating_add(1);
            if map
                .lookup_into(&key, &mut value, MapFlags::ANY)
                .unwrap_or(false)
            {
                process_flow_entry(
                    map,
                    &key,
                    &value,
                    now_ns,
                    tcp_idle_timeout_seconds,
                    udp_idle_timeout_seconds,
                    &mut snapshot,
                    &mut retained_entries,
                );
            }
        }
    }
    Ok(FlowMapSnapshot {
        flows: snapshot,
        retained_entries,
        keys_scanned,
    })
}

fn process_flow_entry<M: MapCore + ?Sized>(
    map: &M,
    raw_key: &[u8],
    raw_value: &[u8],
    now_ns: u64,
    tcp_idle_timeout_seconds: u64,
    udp_idle_timeout_seconds: u64,
    snapshot: &mut Vec<(FlowKey, FlowCounters)>,
    retained_entries: &mut u64,
) {
    let Ok(key) = FlowKey::try_from(raw_key) else {
        return;
    };
    let Ok(mut counters) = FlowCounters::try_from(raw_value) else {
        return;
    };
    if flow_is_idle(
        &key,
        &counters,
        now_ns,
        tcp_idle_timeout_seconds,
        udp_idle_timeout_seconds,
    ) {
        match map.lookup_and_delete(raw_key) {
            Ok(Some(latest)) => {
                if let Ok(latest) = FlowCounters::try_from(latest.as_slice()) {
                    counters = latest;
                }
            }
            Ok(None) => {}
            Err(_) => *retained_entries = (*retained_entries).saturating_add(1),
        }
    } else {
        *retained_entries = (*retained_entries).saturating_add(1);
    }
    snapshot.push((key, counters));
}

fn flow_is_idle(
    key: &FlowKey,
    counters: &FlowCounters,
    now_ns: u64,
    tcp_idle_timeout_seconds: u64,
    udp_idle_timeout_seconds: u64,
) -> bool {
    let timeout_seconds = if key.protocol == 6 {
        tcp_idle_timeout_seconds
    } else {
        udp_idle_timeout_seconds
    };
    now_ns.saturating_sub(counters.last_seen_ns) > timeout_seconds.saturating_mul(1_000_000_000)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct InterfaceCounters {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InterfaceCounterHealth {
    snapshot: Option<InterfaceCounters>,
    delta_bytes: u64,
    delta_packets: u64,
    status: CounterSanityStatus,
}

struct InterfaceCounterSanity {
    interface: String,
    enabled: bool,
    min_bytes: u64,
    max_unaccounted_ratio: u64,
    previous: Option<InterfaceCounters>,
}

impl InterfaceCounterSanity {
    fn new(interface: &str, enabled: bool, min_bytes: u64, max_unaccounted_ratio: u64) -> Self {
        Self {
            interface: interface.to_owned(),
            enabled,
            min_bytes,
            max_unaccounted_ratio,
            previous: None,
        }
    }

    fn observe(
        &mut self,
        flow_delta_bytes: u64,
        _flow_delta_packets: u64,
    ) -> InterfaceCounterHealth {
        if !self.enabled {
            return InterfaceCounterHealth {
                snapshot: None,
                delta_bytes: 0,
                delta_packets: 0,
                status: CounterSanityStatus::Disabled,
            };
        }
        let Ok(snapshot) = read_interface_counters(&self.interface) else {
            self.previous = None;
            return InterfaceCounterHealth {
                snapshot: None,
                delta_bytes: 0,
                delta_packets: 0,
                status: CounterSanityStatus::Unknown,
            };
        };
        let Some(previous) = self.previous.replace(snapshot) else {
            return InterfaceCounterHealth {
                snapshot: Some(snapshot),
                delta_bytes: 0,
                delta_packets: 0,
                status: CounterSanityStatus::Unknown,
            };
        };
        let delta_bytes = snapshot
            .rx_bytes
            .saturating_sub(previous.rx_bytes)
            .saturating_add(snapshot.tx_bytes.saturating_sub(previous.tx_bytes));
        let delta_packets = snapshot
            .rx_packets
            .saturating_sub(previous.rx_packets)
            .saturating_add(snapshot.tx_packets.saturating_sub(previous.tx_packets));
        InterfaceCounterHealth {
            snapshot: Some(snapshot),
            delta_bytes,
            delta_packets,
            status: counter_sanity_status(
                delta_bytes,
                flow_delta_bytes,
                self.min_bytes,
                self.max_unaccounted_ratio,
            ),
        }
    }
}

fn counter_sanity_status(
    interface_delta_bytes: u64,
    flow_delta_bytes: u64,
    min_bytes: u64,
    max_unaccounted_ratio: u64,
) -> CounterSanityStatus {
    if interface_delta_bytes < min_bytes {
        return CounterSanityStatus::Ok;
    }
    if flow_delta_bytes == 0
        || interface_delta_bytes > flow_delta_bytes.saturating_mul(max_unaccounted_ratio)
    {
        CounterSanityStatus::Degraded
    } else {
        CounterSanityStatus::Ok
    }
}

fn read_interface_counters(interface: &str) -> std::io::Result<InterfaceCounters> {
    let base = Path::new("/sys/class/net")
        .join(interface)
        .join("statistics");
    Ok(InterfaceCounters {
        rx_bytes: read_counter_file(&base.join("rx_bytes"))?,
        tx_bytes: read_counter_file(&base.join("tx_bytes"))?,
        rx_packets: read_counter_file(&base.join("rx_packets"))?,
        tx_packets: read_counter_file(&base.join("tx_packets"))?,
    })
}

fn read_counter_file(path: &Path) -> std::io::Result<u64> {
    fs::read_to_string(path).and_then(|value| {
        value
            .trim()
            .parse::<u64>()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    })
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
                && truthy_uci_value(fields[2])
        })
}

#[cfg(test)]
fn truthy_uci_value(value: &str) -> bool {
    matches!(
        value
            .trim_matches(|character| character == '\'' || character == '"')
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes" | "enabled"
    )
}

fn resolve_interface(interface: &str) -> Result<i32, AgentError> {
    let ifindex = if_nametoindex(interface).map_err(|error| {
        let candidates = network::candidate_capture_interfaces();
        if candidates.is_empty() {
            AgentError::MissingInterface(format!(
                "{interface:?} ({error}); configure capture interfaces with --interface <name> or interfaces = [\"...\"] in /etc/netqmon/agent.toml"
            ))
        } else {
            AgentError::MissingInterface(format!(
                "{interface:?} ({error}); available interfaces: {}; configure with --interface <name> or interfaces = [\"...\"] in /etc/netqmon/agent.toml",
                candidates.join(", ")
            ))
        }
    })?;
    i32::try_from(ifindex).map_err(|error| {
        AgentError::MissingInterface(format!("{interface:?} has an invalid index ({error})"))
    })
}

fn probe_map_creation() -> Result<(), AgentError> {
    let opts = map_options::map_create_options();

    MapHandle::create(
        MapType::Hash,
        Some("nqm_hash_prb"),
        size_of::<u32>() as u32,
        size_of::<u32>() as u32,
        1,
        &opts,
    )
    .map(drop)
    .map_err(|err| classify_map_error("Hash", err))?;

    MapHandle::create(
        MapType::LruHash,
        Some("nqm_lru_prb"),
        size_of::<u32>() as u32,
        size_of::<u64>() as u32,
        1,
        &opts,
    )
    .map(drop)
    .map_err(|err| classify_map_error("LRU hash", err))?;

    MapHandle::create(
        MapType::Array,
        Some("nqm_arr_prb"),
        size_of::<u32>() as u32,
        size_of::<u64>() as u32,
        1,
        &opts,
    )
    .map(drop)
    .map_err(|err| classify_map_error("Array", err))?;

    MapHandle::create(MapType::RingBuf, Some("nqm_rb_prb"), 0, 0, 4096, &opts)
        .map(drop)
        .map_err(|err| classify_map_error("Ringbuf (requires Linux >= 5.8)", err))?;

    Ok(())
}

fn classify_map_error(map_name: &str, error: libbpf_rs::Error) -> AgentError {
    let detail = format!("could not create {map_name} map ({error})");
    match error.kind() {
        ErrorKind::PermissionDenied => AgentError::PermissionDenied(detail),
        ErrorKind::Unsupported => AgentError::BpfUnavailable(detail),
        _ => AgentError::MapCreationFailed(detail),
    }
}

#[derive(Clone, Copy)]
enum BpfStage {
    Open,
    Load,
}

fn classify_bpf_error(stage: BpfStage, error: libbpf_rs::Error) -> AgentError {
    let detail = match stage {
        BpfStage::Open => format!("could not open embedded object ({error})"),
        BpfStage::Load => format!("could not load classifier ({error:#})"),
    };

    match error.kind() {
        ErrorKind::PermissionDenied => AgentError::PermissionDenied(detail),
        _ => AgentError::BpfUnavailable(detail),
    }
}

fn classify_tc_error(interface: &str, error: libbpf_rs::Error) -> AgentError {
    let detail = format!("could not attach to {interface:?} ({error})");
    if error.kind() == ErrorKind::PermissionDenied {
        AgentError::PermissionDenied(detail)
    } else {
        AgentError::TcUnavailable(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AgentError, BpfStage, ConntrackRefreshBudget, CounterSanityStatus,
        OBSERVED_IFINDEX_BRIDGE_MASTER, OBSERVED_IFINDEX_NORMAL, PendingSampleEvents,
        SAMPLE_EVENT_HEADER_SIZE, SAMPLE_EVENT_MAX_PAYLOAD_SIZE, classify_bpf_error,
        classify_map_error, classify_tc_error, counter_sanity_status,
        firewall_hw_flow_offload_enabled, flow_is_idle, hook_description, is_l3_link_type,
        merge_bridge_observation_interfaces, observation_hooks, reconcile_observed_ifindex_diff,
        register_sample_flow_alias, resolve_flow_egress_ifindexes,
    };
    use crate::conntrack::ConntrackContext;
    use crate::flow::{FlowCounters, FlowKey};
    use crate::policy::flow_alias::PolicyFlowAliasCache;
    use libbpf_rs::Error as LibbpfError;
    use nix::libc::{EINVAL, ENOSYS, EPERM};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Instant;

    #[test]
    fn all_observation_points_attach_deduplicating_egress() {
        assert_eq!(observation_hooks(), (true, true));
        assert_eq!(hook_description(true, true, 2), "ingress and egress hooks");
    }

    #[test]
    fn reports_required_startup_error_categories() {
        let cases = [
            AgentError::MissingInterface("eth-missing".into()),
            AgentError::PermissionDenied("operation rejected".into()),
            AgentError::BpfUnavailable("syscall missing".into()),
            AgentError::TcUnavailable("clsact missing".into()),
            AgentError::MapCreationFailed("LRU map rejected".into()),
        ];
        let expected = [
            "missing interface",
            "permission denied",
            "BPF unavailable",
            "TC unavailable",
            "map creation failed",
        ];

        for (error, prefix) in cases.iter().zip(expected) {
            assert!(error.to_string().starts_with(prefix));
        }
    }

    #[test]
    fn classifies_libbpf_failures_by_startup_stage() {
        let permission = classify_bpf_error(BpfStage::Load, LibbpfError::from_raw_os_error(EPERM));
        assert!(matches!(permission, AgentError::PermissionDenied(_)));

        let unavailable =
            classify_bpf_error(BpfStage::Open, LibbpfError::from_raw_os_error(ENOSYS));
        assert!(matches!(unavailable, AgentError::BpfUnavailable(_)));

        let map = classify_map_error("LRU hash", LibbpfError::from_raw_os_error(EINVAL));
        assert!(matches!(map, AgentError::MapCreationFailed(_)));

        let tc = classify_tc_error("eth0", LibbpfError::from_raw_os_error(ENOSYS));
        assert!(matches!(tc, AgentError::TcUnavailable(_)));
    }

    #[test]
    fn parses_openwrt_firewall_hfo_option() {
        assert!(firewall_hw_flow_offload_enabled(
            r#"
config defaults
    option flow_offloading '1'
    option flow_offloading_hw '1'
"#
        ));
        assert!(firewall_hw_flow_offload_enabled(
            r#"
config defaults
    option flow_offloading_hw "yes"
"#
        ));
        assert!(!firewall_hw_flow_offload_enabled(
            r#"
config defaults
    # option flow_offloading_hw '1'
    option flow_offloading_hw '0'
"#
        ));
    }

    #[test]
    fn flags_large_interface_counter_gap_as_degraded() {
        assert_eq!(
            counter_sanity_status(1_024, 0, 64 * 1024, 4),
            CounterSanityStatus::Ok
        );
        assert_eq!(
            counter_sanity_status(128 * 1024, 0, 64 * 1024, 4),
            CounterSanityStatus::Degraded
        );
        assert_eq!(
            counter_sanity_status(128 * 1024, 64 * 1024, 64 * 1024, 4),
            CounterSanityStatus::Ok
        );
        assert_eq!(
            counter_sanity_status(512 * 1024, 64 * 1024, 64 * 1024, 4),
            CounterSanityStatus::Degraded
        );
    }

    #[test]
    fn limits_on_demand_conntrack_refresh_to_once_per_poll() {
        let mut budget = ConntrackRefreshBudget::default();
        assert!(budget.claim());
        assert!(!budget.claim());
        assert!(!budget.claim());
        assert!(ConntrackRefreshBudget::default().claim());
    }

    #[test]
    fn expires_flow_entries_using_protocol_idle_timeouts() {
        let key = FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook: 0,
            ifindex: 1,
            source_address: [0; 16],
            destination_address: [0; 16],
            source_port: 1234,
            destination_port: 443,
        };
        let counters = FlowCounters {
            last_seen_ns: 10_000_000_000,
            ..FlowCounters::default()
        };

        assert!(!flow_is_idle(&key, &counters, 130_000_000_000, 120, 30));
        assert!(flow_is_idle(&key, &counters, 131_000_000_000, 120, 30));

        let udp_key = FlowKey {
            protocol: 17,
            ..key
        };
        assert!(!flow_is_idle(&udp_key, &counters, 40_000_000_000, 120, 30));
        assert!(flow_is_idle(&udp_key, &counters, 41_000_000_000, 120, 30));
    }

    #[test]
    fn bounds_pending_sample_events_and_records_drops() {
        let events = PendingSampleEvents::new(1);
        let mut sample = vec![0; 80];
        sample[72..76].copy_from_slice(&42_u32.to_ne_bytes());

        events.push(&sample);
        events.push(&sample);

        assert_eq!(events.drain().len(), 1);
        assert_eq!(events.drops(), (1, 42));
    }

    #[test]
    fn pending_sample_events_copy_only_the_captured_payload() {
        let events = PendingSampleEvents::new(1);
        let mut sample = vec![0; SAMPLE_EVENT_HEADER_SIZE + SAMPLE_EVENT_MAX_PAYLOAD_SIZE];
        sample[72..76].copy_from_slice(&100_u32.to_ne_bytes());

        events.push(&sample);

        assert_eq!(
            events.drain().front().map(Vec::len),
            Some(SAMPLE_EVENT_HEADER_SIZE + 100)
        );
    }

    #[test]
    fn disabled_sample_ringbuf_aligns_to_kernel_page_size() {
        const DEFAULT_RINGBUF: u32 = 1 << 20;
        assert_eq!(
            super::disabled_sample_ringbuf_size(Some(4096), DEFAULT_RINGBUF),
            Some(4096)
        );
        assert_eq!(
            super::disabled_sample_ringbuf_size(Some(16_384), DEFAULT_RINGBUF),
            Some(16_384)
        );
        assert_eq!(
            super::disabled_sample_ringbuf_size(Some(65_536), DEFAULT_RINGBUF),
            Some(65_536)
        );
        assert_eq!(
            super::disabled_sample_ringbuf_size(Some(DEFAULT_RINGBUF as usize), DEFAULT_RINGBUF),
            None
        );
        assert_eq!(
            super::disabled_sample_ringbuf_size(Some(12_288), DEFAULT_RINGBUF),
            None
        );
        assert_eq!(
            super::disabled_sample_ringbuf_size(None, DEFAULT_RINGBUF),
            None
        );
    }

    #[test]
    fn bridge_observation_retains_bridge_master_alongside_members_and_secondary_interfaces() {
        let configured = vec![("br-lan".to_owned(), 5), ("wan0".to_owned(), 4)];
        let members = vec![("eth0".to_owned(), 2), ("wlan0".to_owned(), 3)];
        let merged = merge_bridge_observation_interfaces(&configured, members, true);
        assert_eq!(
            merged,
            vec![
                ("br-lan".to_owned(), 5),
                ("eth0".to_owned(), 2),
                ("wan0".to_owned(), 4),
                ("wlan0".to_owned(), 3),
            ]
        );
    }

    #[test]
    fn l3_link_type_recognizes_ppp_and_raw_ip_interfaces() {
        assert!(is_l3_link_type("512"));
        assert!(is_l3_link_type("512\n"));
        assert!(is_l3_link_type("65534"));
        assert!(!is_l3_link_type("1"));
        assert!(!is_l3_link_type("772"));
        assert!(!is_l3_link_type(""));
    }

    #[test]
    fn observed_ifindex_diff_removes_only_stale_managed_ports_and_preserves_unmanaged_ifb() {
        let previous = BTreeMap::from([
            (2, OBSERVED_IFINDEX_NORMAL),
            (3, OBSERVED_IFINDEX_NORMAL),
            (5, OBSERVED_IFINDEX_BRIDGE_MASTER),
        ]);
        let next = BTreeMap::from([
            (2, OBSERVED_IFINDEX_NORMAL),
            (7, OBSERVED_IFINDEX_NORMAL),
            (5, OBSERVED_IFINDEX_BRIDGE_MASTER),
        ]);
        let (stale, upserts) = reconcile_observed_ifindex_diff(&previous, &next);
        assert_eq!(stale, vec![3]);
        assert_eq!(
            upserts,
            vec![
                (2, OBSERVED_IFINDEX_NORMAL),
                (5, OBSERVED_IFINDEX_BRIDGE_MASTER),
                (7, OBSERVED_IFINDEX_NORMAL),
            ]
        );
        // An external IFB ifindex (e.g. 99) is not in `stale`, so hotplug leaves it intact.
        assert!(!stale.contains(&99));
    }

    #[test]
    fn two_port_router_resolves_distinct_upload_and_download_egress_ifindexes() {
        let mut network = crate::normalization::NetworkContext::default();
        network.snapshot.routes.push(crate::topology::RouteInfo {
            destination: "0.0.0.0/0".parse().unwrap(),
            gateway: Some("203.0.113.1".parse().unwrap()),
            interface: "wan0".to_owned(),
        });
        let observation = vec![
            ("br-lan".to_owned(), 5),
            ("eth0".to_owned(), 2),
            ("wan0".to_owned(), 4),
        ];
        assert_eq!(
            resolve_flow_egress_ifindexes(
                "br-lan",
                &observation,
                &network,
                crate::normalization::PathType::Forwarded,
                4,
                None,
            ),
            Some((4, 5))
        );
        assert_eq!(
            resolve_flow_egress_ifindexes(
                "br-lan",
                &observation,
                &network,
                crate::normalization::PathType::Forwarded,
                4,
                Some(2),
            ),
            Some((2, 2))
        );
    }

    #[test]
    fn sample_event_eagerly_populates_flow_alias_cache_before_poll_tick() {
        let mut network = crate::normalization::NetworkContext::default();
        network
            .add_interface_address("192.168.1.1".parse().unwrap(), 24)
            .unwrap();
        network.snapshot.routes.push(crate::topology::RouteInfo {
            destination: "0.0.0.0/0".parse().unwrap(),
            gateway: Some("203.0.113.1".parse().unwrap()),
            interface: "wan0".to_owned(),
        });
        let key = FlowKey {
            ip_version: 4,
            protocol: 6,
            direction: 0,
            hook: 1,
            ifindex: 2,
            source_address: [192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            destination_address: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            source_port: 50_000,
            destination_port: 443,
        };
        let conntrack = ConntrackContext::parse(
            "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.1.10 dst=1.1.1.1 sport=50000 dport=443 src=1.1.1.1 dst=203.0.113.5 sport=443 dport=60000",
        );
        let mut sample = netqmon_protocol::v1::FlowSample {
            flow_id: "flow".to_owned(),
            policy_flow_id: "00112233445566778899aabbccddeeff".to_owned(),
            key: None,
            packets: Vec::new(),
            total_captured_bytes: 0,
        };
        let cache = Mutex::new(PolicyFlowAliasCache::default());
        let devices = std::collections::HashMap::from([(
            "192.168.1.10".parse().unwrap(),
            crate::identity::MacAddress::from_bytes(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]).unwrap(),
        )]);
        let observation = vec![
            ("br-lan".to_owned(), 5),
            ("eth0".to_owned(), 2),
            ("wan0".to_owned(), 4),
        ];
        let mut cache_full = 0;
        let mut partial = 0;
        register_sample_flow_alias(
            &mut sample,
            &key,
            &network,
            &conntrack,
            &cache,
            &devices,
            "br-lan",
            &observation,
            None,
            &mut cache_full,
            &mut partial,
            Instant::now(),
        );
        let guard = cache.lock().unwrap();
        assert_eq!(
            guard.client_mac("00112233445566778899aabbccddeeff"),
            Some("aa:bb:cc:dd:ee:ff")
        );
        let aliases = guard
            .aliases("00112233445566778899aabbccddeeff")
            .expect("aliases populated eagerly");
        assert!(
            aliases
                .iter()
                .any(|alias| alias.hook == 1 && alias.ifindex == 5)
        );
        assert!(
            aliases
                .iter()
                .any(|alias| alias.hook == 2 && alias.ifindex == 5)
        );
        assert!(
            aliases
                .iter()
                .any(|alias| alias.hook == 2 && alias.ifindex == 4)
        );
    }
}

#[allow(unsafe_code)]
fn system_page_size() -> Option<usize> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes no pointers and returns either the
    // kernel page size or `-1` on error.
    let size = unsafe { nix::libc::sysconf(nix::libc::_SC_PAGESIZE) };
    usize::try_from(size).ok().filter(|&value| value > 0)
}

/// Computes the smallest valid `BPF_MAP_TYPE_RINGBUF` size (a power-of-two
/// multiple of the kernel page size) when sampling is disabled, never growing
/// beyond the compiled skeleton's default `max_entries`.
fn disabled_sample_ringbuf_size(page_size: Option<usize>, default_entries: u32) -> Option<u32> {
    let page = page_size?.max(4096);
    if !page.is_power_of_two() {
        return None;
    }
    let candidate = u32::try_from(page).ok()?;
    (candidate < default_entries).then_some(candidate)
}

fn read_indexed_counter<M: MapCore>(map: &M, index: u32) -> u64 {
    map.lookup(&index.to_ne_bytes(), MapFlags::ANY)
        .ok()
        .flatten()
        .and_then(|bytes| bytes.as_slice().try_into().ok().map(u64::from_ne_bytes))
        .unwrap_or(0)
}
