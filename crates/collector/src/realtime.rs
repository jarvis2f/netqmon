use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use netqmon_protocol::v1::{
    CounterSanityStatus, FlowLifecycle, FlowScope as WireFlowScope, NatType, OffloadStatus,
    PathType as WirePathType, TelemetryBatch,
};
use netqmon_storage::FlowAttribution;
use serde::Serialize;
use tokio::sync::broadcast;

use crate::query_api::effective_application_id;

pub(crate) const DEFAULT_INTERVAL_MS: u64 = 1_000;
const MAX_HISTORY_POINTS: usize = 900;
const MAX_ACTIVE_FLOWS: usize = 10_000;
const EVENT_CHANNEL_CAPACITY: usize = 128;
const ACTIVE_CLIENT_WINDOW_MS: u64 = 30_000;
const CLIENT_RATE_WINDOW_MS: u64 = 2_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct Throughput {
    pub(crate) upload_bytes_per_second: u64,
    pub(crate) download_bytes_per_second: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ThroughputPoint {
    pub(crate) timestamp: u64,
    pub(crate) upload_bytes_per_second: u64,
    pub(crate) download_bytes_per_second: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct ScopedThroughput {
    pub(crate) internet: Throughput,
    pub(crate) internal: Throughput,
    pub(crate) tunnel: Throughput,
    pub(crate) unknown: Throughput,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct GatewayHealthSnapshot {
    pub(crate) observed_at: u64,
    pub(crate) uptime_seconds: u64,
    pub(crate) dropped_batches: u64,
    pub(crate) dns_dropped_events: u64,
    pub(crate) protocol_probe_dropped_events: u64,
    pub(crate) tracked_flows: u64,
    pub(crate) agent_version: String,
    pub(crate) kernel_version: String,
    pub(crate) openwrt_version: String,
    pub(crate) hardware_flow_offload: String,
    pub(crate) capture_interface: String,
    pub(crate) capture_interfaces: Vec<String>,
    pub(crate) interface_rx_bytes: u64,
    pub(crate) interface_tx_bytes: u64,
    pub(crate) interface_rx_packets: u64,
    pub(crate) interface_tx_packets: u64,
    pub(crate) interface_delta_bytes: u64,
    pub(crate) interface_delta_packets: u64,
    pub(crate) flow_delta_bytes: u64,
    pub(crate) flow_delta_packets: u64,
    pub(crate) interface_counter_sanity: String,
    pub(crate) topology: Option<TopologySummarySnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TopologySegmentSnapshot {
    pub(crate) subnet: String,
    pub(crate) interface: String,
    pub(crate) role: String,
    pub(crate) confidence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct TopologySummarySnapshot {
    pub(crate) topology_mode: String,
    pub(crate) agent_addresses: Vec<String>,
    pub(crate) upstream_gateway: String,
    pub(crate) segments: Vec<TopologySegmentSnapshot>,
    pub(crate) nat_status: String,
    pub(crate) attach_backend: String,
    pub(crate) attach_order: String,
    pub(crate) ipv4_coverage: String,
    pub(crate) ipv6_coverage: String,
    pub(crate) icmp_redirect: String,
    pub(crate) software_flow_offload: String,
    pub(crate) hardware_flow_offload: String,
    pub(crate) topology_warnings: Vec<String>,
    pub(crate) confidence: u32,
    pub(crate) capture_interface: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct ActiveFlowSnapshot {
    pub(crate) id: Arc<str>,
    pub(crate) client_ip: String,
    pub(crate) client_port: u32,
    pub(crate) remote_ip: String,
    pub(crate) remote_port: u32,
    pub(crate) protocol: u32,
    pub(crate) lifecycle: &'static str,
    pub(crate) application: String,
    pub(crate) category: String,
    pub(crate) domain: Option<String>,
    pub(crate) confidence: f64,
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
    pub(crate) packets: u64,
    pub(crate) last_seen: u64,
    pub(crate) scope: &'static str,
    pub(crate) path_type: &'static str,
    pub(crate) nat: &'static str,
    pub(crate) source_segment: String,
    pub(crate) destination_segment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub(crate) struct RealtimeSnapshot {
    pub(crate) generated_at: u64,
    #[serde(skip)]
    pub(crate) agent_batch_time: u64,
    pub(crate) total: Throughput,
    pub(crate) internet: Throughput,
    pub(crate) internal: Throughput,
    pub(crate) tunnel: Throughput,
    pub(crate) unknown: Throughput,
    pub(crate) clients: HashMap<String, Throughput>,
    pub(crate) client_scopes: HashMap<String, ScopedThroughput>,
    pub(crate) applications: HashMap<String, Throughput>,
    pub(crate) active_flows: Vec<Arc<ActiveFlowSnapshot>>,
    pub(crate) history: Vec<ThroughputPoint>,
    #[serde(skip)]
    publication_history_points: usize,
    pub(crate) gateway_health: Option<GatewayHealthSnapshot>,
}

impl RealtimeSnapshot {
    fn client_summary(&self, include_history: bool) -> serde_json::Value {
        let mut counts: HashMap<&str, HashMap<&str, usize>> = HashMap::new();
        for flow in &self.active_flows {
            let scopes = counts.entry(&flow.client_ip).or_default();
            *scopes.entry(flow.scope).or_default() += 1;
            *scopes.entry("all").or_default() += 1;
        }
        let mut summary =
            self.summary_with_points(include_history, self.publication_history_points);
        summary["clients"] = serde_json::json!(self.clients);
        summary["client_scopes"] = serde_json::json!(self.client_scopes);
        summary["active_flow_counts"] = serde_json::json!(counts);
        summary
    }

    /// Overview metrics do not need the full flow list or per-application maps.
    /// Overview queries can request the complete history or the newest point.
    pub(crate) fn summary(&self, include_history: bool) -> serde_json::Value {
        self.summary_with_points(include_history, 1)
    }

    fn summary_with_points(&self, include_history: bool, points: usize) -> serde_json::Value {
        let history = if include_history {
            self.history.as_slice()
        } else {
            &self.history[self.history.len().saturating_sub(points)..]
        };
        serde_json::json!({
            "generated_at": self.generated_at,
            "total": self.total,
            "internet": self.internet,
            "internal": self.internal,
            "tunnel": self.tunnel,
            "unknown": self.unknown,
            "active_client_count": self.clients.len(),
            "active_internet_flow_count": self.active_flows.iter()
                .filter(|flow| flow.scope == "internet").count(),
            "history": history,
            "history_complete": include_history,
            "gateway_health": self.gateway_health,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct GatewayStatusEvent {
    pub(crate) gateway_id: String,
    pub(crate) status: String,
    pub(crate) observed_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DeviceSeenEvent {
    pub(crate) gateway_id: String,
    pub(crate) ip: String,
    pub(crate) mac: String,
    pub(crate) hostname: Option<String>,
    pub(crate) observed_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct WarningEvent {
    pub(crate) code: String,
    pub(crate) message: String,
    pub(crate) observed_at: u64,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum RealtimeEvent {
    Snapshot(Arc<RealtimeSnapshot>),
    GatewayStatus(GatewayStatusEvent),
    DeviceSeen(DeviceSeenEvent),
    Warning(WarningEvent),
}

impl RealtimeEvent {
    pub(crate) fn summary_json(
        &self,
        include_history: bool,
        clients: bool,
    ) -> serde_json::Result<String> {
        match self {
            Self::Snapshot(value) if clients => {
                serde_json::to_string(&value.client_summary(include_history))
            }
            Self::Snapshot(value) => serde_json::to_string(
                &value.summary_with_points(include_history, value.publication_history_points),
            ),
            _ => self.json(),
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Snapshot(_) => "snapshot",
            Self::GatewayStatus(_) => "gateway_status",
            Self::DeviceSeen(_) => "device_seen",
            Self::Warning(_) => "warning",
        }
    }

    pub(crate) fn json(&self) -> serde_json::Result<String> {
        match self {
            Self::Snapshot(value) => serde_json::to_string(value),
            Self::GatewayStatus(value) => serde_json::to_string(value),
            Self::DeviceSeen(value) => serde_json::to_string(value),
            Self::Warning(value) => serde_json::to_string(value),
        }
    }

    pub(crate) fn status_json(&self) -> Option<serde_json::Result<String>> {
        match self {
            Self::Snapshot(value) => Some(serde_json::to_string(&serde_json::json!({
                "generated_at": value.generated_at,
                "gateway_health": value.gateway_health.as_ref().map(|health| {
                    serde_json::json!({ "observed_at": health.observed_at })
                }),
            }))),
            Self::GatewayStatus(_) => Some(self.json()),
            Self::DeviceSeen(_) | Self::Warning(_) => None,
        }
    }
}

pub(crate) struct RealtimeEngine {
    snapshot: Arc<RealtimeSnapshot>,
    pending: Option<RealtimeSnapshot>,
    history: VecDeque<ThroughputPoint>,
    unpublished_history_points: usize,
    gateway_health: Option<GatewayHealthSnapshot>,
    last_publication: Option<tokio::time::Instant>,
    #[cfg(test)]
    snapshot_rebuilds: usize,
    active_flows: HashMap<Arc<str>, Arc<ActiveFlowSnapshot>>,
    flow_order: BTreeSet<(std::cmp::Reverse<u64>, Arc<str>)>,
    recent_clients: HashMap<Arc<str>, (Throughput, u64)>,
    client_order: BTreeSet<(u64, Arc<str>)>,
    last_update_at: Option<u64>,
    sender: broadcast::Sender<RealtimeEvent>,
}

impl Default for RealtimeEngine {
    fn default() -> Self {
        let (sender, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            snapshot: Arc::new(RealtimeSnapshot::default()),
            pending: None,
            history: VecDeque::new(),
            unpublished_history_points: 0,
            gateway_health: None,
            last_publication: None,
            #[cfg(test)]
            snapshot_rebuilds: 0,
            active_flows: HashMap::new(),
            flow_order: BTreeSet::new(),
            recent_clients: HashMap::new(),
            client_order: BTreeSet::new(),
            last_update_at: None,
            sender,
        }
    }
}

impl RealtimeEngine {
    pub(crate) fn snapshot(&self) -> Arc<RealtimeSnapshot> {
        self.snapshot.clone()
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<RealtimeEvent> {
        self.sender.subscribe()
    }

    pub(crate) fn gateway_status(&self, gateway_id: &str, status: &str, observed_at: u64) {
        let _ = self
            .sender
            .send(RealtimeEvent::GatewayStatus(GatewayStatusEvent {
                gateway_id: gateway_id.to_owned(),
                status: status.to_owned(),
                observed_at,
            }));
    }

    pub(crate) fn update(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        observed_at: u64,
        received_at: u64,
    ) {
        let (
            total,
            internet,
            internal,
            tunnel,
            unknown,
            batch_clients,
            client_scopes,
            applications,
        ) = self.apply_flow_deltas(batch, attributions, observed_at);

        for (client_id, rate) in batch_clients {
            let client_key = if let Some((existing_key, _)) =
                self.recent_clients.get_key_value(client_id.as_str())
            {
                Arc::clone(existing_key)
            } else {
                Arc::from(client_id)
            };
            if let Some((_, previous)) = self
                .recent_clients
                .insert(Arc::clone(&client_key), (rate, received_at))
            {
                self.client_order
                    .remove(&(previous, Arc::clone(&client_key)));
            }
            self.client_order.insert((received_at, client_key));
        }
        while self.client_order.first().is_some_and(|(last_seen, _)| {
            received_at.saturating_sub(*last_seen) > ACTIVE_CLIENT_WINDOW_MS
        }) {
            if let Some((_, id)) = self.client_order.pop_first() {
                self.recent_clients.remove(&id);
            }
        }

        if self.history.len() == MAX_HISTORY_POINTS {
            self.history.pop_front();
        }
        self.unpublished_history_points =
            (self.unpublished_history_points + 1).min(MAX_HISTORY_POINTS);
        self.history.push_back(ThroughputPoint {
            timestamp: received_at,
            upload_bytes_per_second: internet.upload_bytes_per_second,
            download_bytes_per_second: internet.download_bytes_per_second,
        });
        if let Some(health) = &batch.health {
            self.gateway_health = Some(GatewayHealthSnapshot {
                observed_at: health.observed_at_unix_ms,
                uptime_seconds: health.uptime_seconds,
                dropped_batches: health.dropped_batches,
                dns_dropped_events: health.dns_dropped_events,
                protocol_probe_dropped_events: health.protocol_probe_dropped_events,
                tracked_flows: health.tracked_flows,
                agent_version: batch.agent_version.clone(),
                kernel_version: health.kernel_version.clone(),
                openwrt_version: health.openwrt_version.clone(),
                hardware_flow_offload:
                    match OffloadStatus::try_from(health.hardware_flow_offload) {
                        Ok(OffloadStatus::Enabled) => "enabled",
                        Ok(OffloadStatus::Disabled) => "disabled",
                        _ => "unknown",
                    }
                    .to_owned(),
                capture_interface: health.capture_interface.clone(),
                capture_interfaces: if health.capture_interfaces.is_empty() {
                    vec![health.capture_interface.clone()]
                } else {
                    health.capture_interfaces.clone()
                },
                interface_rx_bytes: health.interface_rx_bytes,
                interface_tx_bytes: health.interface_tx_bytes,
                interface_rx_packets: health.interface_rx_packets,
                interface_tx_packets: health.interface_tx_packets,
                interface_delta_bytes: health.interface_delta_bytes,
                interface_delta_packets: health.interface_delta_packets,
                flow_delta_bytes: health.flow_delta_bytes,
                flow_delta_packets: health.flow_delta_packets,
                interface_counter_sanity: counter_sanity_name(health.interface_counter_sanity)
                    .to_owned(),
                topology: health
                    .topology
                    .as_ref()
                    .map(|topology| TopologySummarySnapshot {
                        topology_mode: topology.topology_mode.clone(),
                        agent_addresses: topology.agent_addresses.clone(),
                        upstream_gateway: topology.upstream_gateway.clone(),
                        segments: topology
                            .segments
                            .iter()
                            .map(|segment| TopologySegmentSnapshot {
                                subnet: segment.subnet.clone(),
                                interface: segment.interface.clone(),
                                role: segment.role.clone(),
                                confidence: segment.confidence,
                            })
                            .collect(),
                        nat_status: topology.nat_status.clone(),
                        attach_backend: topology.attach_backend.clone(),
                        attach_order: topology.attach_order.clone(),
                        ipv4_coverage: topology.ipv4_coverage.clone(),
                        ipv6_coverage: topology.ipv6_coverage.clone(),
                        icmp_redirect: topology.icmp_redirect.clone(),
                        software_flow_offload: offload_name(topology.software_flow_offload)
                            .to_owned(),
                        hardware_flow_offload: offload_name(topology.hardware_flow_offload)
                            .to_owned(),
                        topology_warnings: topology.topology_warnings.clone(),
                        confidence: topology.confidence,
                        capture_interface: health.capture_interface.clone(),
                    }),
            });
        }
        self.pending = Some(RealtimeSnapshot {
            generated_at: received_at,
            agent_batch_time: observed_at,
            total,
            internet,
            internal,
            tunnel,
            unknown,
            client_scopes,
            applications,
            ..RealtimeSnapshot::default()
        });
        self.publish_batch_events(batch, attributions, received_at);
    }

    // Only the publisher assembles the complete snapshot. Readers may see data
    // up to one publication interval (1 s) behind ingest under normal scheduling.
    pub(crate) fn publish_if_due(&mut self, now: tokio::time::Instant) {
        if self.last_publication.is_some_and(|previous| {
            now.saturating_duration_since(previous)
                < std::time::Duration::from_millis(DEFAULT_INTERVAL_MS)
        }) {
            return;
        }
        self.publish_pending(now);
    }

    pub(super) fn publish_pending(&mut self, now: tokio::time::Instant) {
        let Some(mut snapshot) = self.pending.take() else {
            return;
        };
        snapshot.clients = self
            .recent_clients
            .iter()
            .map(|(id, (rate, last_seen))| {
                let rate =
                    if snapshot.generated_at.saturating_sub(*last_seen) <= CLIENT_RATE_WINDOW_MS {
                        rate.clone()
                    } else {
                        Throughput::default()
                    };
                (id.as_ref().to_owned(), rate)
            })
            .collect();
        snapshot.active_flows = self
            .flow_order
            .iter()
            .filter_map(|(_, id)| self.active_flows.get(id).cloned())
            .collect();
        snapshot.history = self.history.iter().cloned().collect();
        snapshot.publication_history_points = std::mem::take(&mut self.unpublished_history_points);
        snapshot.gateway_health = self.gateway_health.clone();
        self.snapshot = Arc::new(snapshot);
        self.last_publication = Some(now);
        #[cfg(test)]
        {
            self.snapshot_rebuilds += 1;
        }
        let _ = self
            .sender
            .send(RealtimeEvent::Snapshot(self.snapshot.clone()));
    }

    fn apply_flow_deltas(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        observed_at: u64,
    ) -> (
        Throughput,
        Throughput,
        Throughput,
        Throughput,
        Throughput,
        HashMap<String, Throughput>,
        HashMap<String, ScopedThroughput>,
        HashMap<String, Throughput>,
    ) {
        let interval_ms = self
            .last_update_at
            .and_then(|previous| observed_at.checked_sub(previous))
            .filter(|interval| *interval > 0)
            .unwrap_or(DEFAULT_INTERVAL_MS);
        self.last_update_at = Some(observed_at);
        let mut total = Throughput::default();
        let mut internet = Throughput::default();
        let mut internal = Throughput::default();
        let mut tunnel = Throughput::default();
        let mut unknown_scope = Throughput::default();
        let mut clients = HashMap::<String, Throughput>::new();
        let mut client_scopes = HashMap::<String, ScopedThroughput>::new();
        let mut applications = HashMap::<String, Throughput>::new();
        let unknown = FlowAttribution::default();
        for (index, flow) in batch.flows.iter().enumerate() {
            let attribution = attributions.get(index).unwrap_or(&unknown);
            let upload_rate = rate(flow.upload_bytes, interval_ms);
            let download_rate = rate(flow.download_bytes, interval_ms);
            add_rate(&mut total, upload_rate, download_rate);
            let wire_scope = WireFlowScope::try_from(flow.scope).ok();
            add_rate(
                match wire_scope {
                    Some(WireFlowScope::Internet) => &mut internet,
                    Some(WireFlowScope::Internal) => &mut internal,
                    Some(WireFlowScope::Tunnel) => &mut tunnel,
                    _ => &mut unknown_scope,
                },
                upload_rate,
                download_rate,
            );
            let client_ip = format_ip(&flow.client_ip);
            let client_id = client_id(flow);
            if flow.upload_bytes > 0 || flow.download_bytes > 0 || flow.packets > 0 {
                add_rate(
                    clients.entry(client_id.clone()).or_default(),
                    upload_rate,
                    download_rate,
                );
            }
            let scoped = client_scopes.entry(client_id).or_default();
            add_rate(
                match wire_scope {
                    Some(WireFlowScope::Internet) => &mut scoped.internet,
                    Some(WireFlowScope::Internal) => &mut scoped.internal,
                    Some(WireFlowScope::Tunnel) => &mut scoped.tunnel,
                    _ => &mut scoped.unknown,
                },
                upload_rate,
                download_rate,
            );
            let (application, _) =
                effective_application_id(&attribution.application_id, &attribution.protocol_id);
            add_rate(
                applications.entry(application.into_owned()).or_default(),
                upload_rate,
                download_rate,
            );
            self.update_active_flow(flow, attribution, client_ip);
        }
        self.evict_oldest_flows();
        (
            total,
            internet,
            internal,
            tunnel,
            unknown_scope,
            clients,
            client_scopes,
            applications,
        )
    }

    fn update_active_flow(
        &mut self,
        flow: &netqmon_protocol::v1::FlowDelta,
        attribution: &FlowAttribution,
        client_ip: String,
    ) {
        let id_raw = flow_id(flow);
        if let Some(previous) = self.active_flows.get(id_raw.as_str()) {
            self.flow_order.remove(&(
                std::cmp::Reverse(previous.last_seen),
                Arc::clone(&previous.id),
            ));
        }
        match FlowLifecycle::try_from(flow.lifecycle) {
            Ok(FlowLifecycle::Ended) => {
                self.active_flows.remove(id_raw.as_str());
                return;
            }
            Ok(FlowLifecycle::Active | FlowLifecycle::Idle) => {}
            _ => {
                if let Some(previous) = self.active_flows.get(id_raw.as_str()) {
                    self.flow_order.insert((
                        std::cmp::Reverse(previous.last_seen),
                        Arc::clone(&previous.id),
                    ));
                }
                return;
            }
        }
        let key_for_order = if let Some(current) = self.active_flows.get_mut(id_raw.as_str()) {
            let current = Arc::make_mut(current);
            current.lifecycle = lifecycle_name(flow.lifecycle);
            current.upload_bytes = current.upload_bytes.saturating_add(flow.upload_bytes);
            current.download_bytes = current.download_bytes.saturating_add(flow.download_bytes);
            current.packets = current.packets.saturating_add(flow.packets);
            current.last_seen = current.last_seen.max(flow.last_seen_unix_ms);
            current.scope = scope_name(flow.scope);
            current.path_type = path_name(flow.path_type);
            current.nat = nat_name(flow.nat);
            current.source_segment.clone_from(&flow.source_segment);
            current
                .destination_segment
                .clone_from(&flow.destination_segment);
            if attribution.confidence.total_cmp(&current.confidence) != Ordering::Less {
                current.application.clone_from(&attribution.application_id);
                current.category.clone_from(&attribution.category_id);
                current.domain.clone_from(&attribution.domain);
                current.confidence = attribution.confidence;
            }
            (
                std::cmp::Reverse(current.last_seen),
                Arc::clone(&current.id),
            )
        } else {
            let id: Arc<str> = Arc::from(id_raw);
            let last_seen = flow.last_seen_unix_ms;
            let snapshot = Arc::new(ActiveFlowSnapshot {
                id: Arc::clone(&id),
                client_ip,
                client_port: flow.client_port,
                remote_ip: format_ip(&flow.remote_ip),
                remote_port: flow.remote_port,
                protocol: flow.protocol,
                lifecycle: lifecycle_name(flow.lifecycle),
                application: attribution.application_id.clone(),
                category: attribution.category_id.clone(),
                domain: attribution.domain.clone(),
                confidence: attribution.confidence,
                upload_bytes: flow.upload_bytes,
                download_bytes: flow.download_bytes,
                packets: flow.packets,
                last_seen,
                scope: scope_name(flow.scope),
                path_type: path_name(flow.path_type),
                nat: nat_name(flow.nat),
                source_segment: flow.source_segment.clone(),
                destination_segment: flow.destination_segment.clone(),
            });
            self.active_flows.insert(Arc::clone(&id), snapshot);
            (std::cmp::Reverse(last_seen), id)
        };
        self.flow_order.insert(key_for_order);
    }

    fn publish_batch_events(
        &self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        observed_at: u64,
    ) {
        self.gateway_status(&batch.gateway_id, "online", observed_at);
        for device in &batch.device_observations {
            let _ = self.sender.send(RealtimeEvent::DeviceSeen(DeviceSeenEvent {
                gateway_id: batch.gateway_id.clone(),
                ip: format_ip(&device.ip),
                mac: format_mac(&device.mac),
                hostname: (!device.hostname.is_empty()).then(|| device.hostname.clone()),
                observed_at: device.last_seen_unix_ms,
            }));
        }
        let unknown_count = attributions
            .iter()
            .filter(|attribution| attribution.application_id == "unknown")
            .count();
        if unknown_count > 0 {
            let _ = self.sender.send(RealtimeEvent::Warning(WarningEvent {
                code: "unclassified_flows".to_owned(),
                message: format!("{unknown_count} flows had no matching application rule"),
                observed_at,
            }));
        }
    }

    fn evict_oldest_flows(&mut self) {
        while self.active_flows.len() > MAX_ACTIVE_FLOWS {
            let Some((_, id)) = self.flow_order.pop_last() else {
                break;
            };
            self.active_flows.remove(&id);
        }
    }
}

fn add_rate(throughput: &mut Throughput, upload: u64, download: u64) {
    throughput.upload_bytes_per_second = throughput.upload_bytes_per_second.saturating_add(upload);
    throughput.download_bytes_per_second = throughput
        .download_bytes_per_second
        .saturating_add(download);
}

fn rate(bytes: u64, interval_ms: u64) -> u64 {
    bytes.saturating_mul(1_000) / interval_ms
}

fn counter_sanity_name(value: i32) -> &'static str {
    let Ok(status) = CounterSanityStatus::try_from(value) else {
        return "unknown";
    };
    match status {
        CounterSanityStatus::Ok => "ok",
        CounterSanityStatus::Degraded => "degraded",
        CounterSanityStatus::Disabled => "disabled",
        _ => "unknown",
    }
}

fn offload_name(value: i32) -> &'static str {
    match OffloadStatus::try_from(value) {
        Ok(OffloadStatus::Enabled) => "enabled",
        Ok(OffloadStatus::Disabled) => "disabled",
        _ => "unknown",
    }
}

fn scope_name(value: i32) -> &'static str {
    match WireFlowScope::try_from(value) {
        Ok(WireFlowScope::Internet) => "internet",
        Ok(WireFlowScope::Internal) => "internal",
        Ok(WireFlowScope::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

fn path_name(value: i32) -> &'static str {
    match WirePathType::try_from(value) {
        Ok(WirePathType::Forwarded) => "forwarded",
        Ok(WirePathType::Internal) => "internal",
        Ok(WirePathType::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

fn nat_name(value: i32) -> &'static str {
    match NatType::try_from(value) {
        Ok(NatType::None) => "none",
        Ok(NatType::Snat) => "snat",
        Ok(NatType::Dnat) => "dnat",
        Ok(NatType::Both) => "both",
        _ => "unknown",
    }
}

fn flow_id(flow: &netqmon_protocol::v1::FlowDelta) -> String {
    format!(
        "{}:{}-{}:{}-{}-{}",
        format_ip(&flow.client_ip),
        flow.client_port,
        format_ip(&flow.remote_ip),
        flow.remote_port,
        flow.protocol,
        flow.direction
    )
}

fn client_id(flow: &netqmon_protocol::v1::FlowDelta) -> String {
    if flow.client_mac.len() == 6 {
        format_mac(&flow.client_mac)
    } else {
        format_ip(&flow.client_ip)
    }
}

fn lifecycle_name(lifecycle: i32) -> &'static str {
    match FlowLifecycle::try_from(lifecycle) {
        Ok(FlowLifecycle::Active) => "active",
        Ok(FlowLifecycle::Idle) => "idle",
        Ok(FlowLifecycle::Ended) => "ended",
        _ => "unspecified",
    }
}

pub(crate) fn format_ip(bytes: &[u8]) -> String {
    match bytes {
        [a, b, c, d] => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)).to_string(),
        bytes if bytes.len() == 16 => {
            let octets: [u8; 16] = bytes.try_into().unwrap_or([0; 16]);
            IpAddr::V6(Ipv6Addr::from(octets)).to_string()
        }
        _ => "unknown".to_owned(),
    }
}

fn format_mac(bytes: &[u8]) -> String {
    if bytes.len() != 6 {
        return "unknown".to_owned();
    }
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests;
