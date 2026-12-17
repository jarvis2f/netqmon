//! Optional, transient journal projection tap. No observer runs during a write.
use netqmon_protocol::v1::{Direction, FlowDelta};

use super::{
    Application, ApplicationId, ContributionKey, ContributionTally, DeviceId, DurabilityPipeline,
    FlowAttribution, FlowScope, FlowSessionKey, GatewayId, IpVersion, TrafficEngine,
};

/// The dimensions used by live Internet analysis. A missing side of a change
/// means that side is outside the Internet ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct InternetSlice {
    pub device_id: DeviceId,
    pub application_id: ApplicationId,
    pub is_unknown: bool,
}

/// One additive delta or a pair of correction legs for the same directed
/// lifetime. The caller supplies the gateway name when formatting session IDs.
#[derive(Clone, Copy, Debug)]
pub struct BehaviorChange {
    pub session: FlowSessionKey,
    pub minute_ms: i64,
    pub before: Option<InternetSlice>,
    pub after: Option<InternetSlice>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Default)]
pub struct BehaviorChanges {
    pub events: Vec<BehaviorChange>,
    pub count: u64,
    pub latest_ms: i64,
    limit: usize,
}

impl BehaviorChanges {
    /// Bounded builder for backends that reconstruct additive minute
    /// contributions outside the Local traffic journal (for example the
    /// committed `ClickHouse` ingest path).
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// Appends one additive event while preserving the overflow contract:
    /// `count` and `latest_ms` advance even after the event buffer is full so
    /// the consumer can detect loss and never trust a truncated batch.
    pub fn push(&mut self, change: BehaviorChange) {
        self.count = self.count.saturating_add(1);
        self.latest_ms = self.latest_ms.max(change.minute_ms);
        if self.events.len() < self.limit {
            self.events.push(change);
        }
    }

    pub(super) fn record(
        &mut self,
        ingest: &DurabilityPipeline,
        session: FlowSessionKey,
        previous: Option<ContributionKey>,
        current: ContributionKey,
        tally: ContributionTally,
    ) {
        let internet = |key: ContributionKey| {
            (key.scope == FlowScope::Internet).then_some((key.device_id, key.application_id))
        };
        let before = previous.and_then(internet);
        let after = internet(current);
        if before == after || (tally.upload_bytes == 0 && tally.download_bytes == 0) {
            return;
        }
        self.count = self.count.saturating_add(1);
        self.latest_ms = self.latest_ms.max(current.minute_start_ms);
        if self.events.len() >= self.limit {
            return;
        }
        let resolve = |(device_id, application_id): (DeviceId, ApplicationId)| {
            ingest
                .resolve(Application, application_id.0)
                .map(|app| InternetSlice {
                    device_id,
                    application_id,
                    is_unknown: !FlowAttribution::known_dimension(app),
                })
        };
        let old = before.and_then(resolve);
        let new = after.and_then(resolve);
        // A missing dimension or an oversized write leaves count > len. The
        // consumer must discard the whole batch and signal loss.
        if old.is_some() != before.is_some() || new.is_some() != after.is_some() {
            return;
        }
        self.events.push(BehaviorChange {
            session,
            minute_ms: current.minute_start_ms,
            before: old,
            after: new,
            upload: tally.upload_bytes,
            download: tally.download_bytes,
        });
    }
}

/// Reconstruct the additive Internet minute contributions of a committed
/// telemetry batch for backends that do not expose the Local traffic journal.
///
/// The `ClickHouse` ingest path stores the same wire `FlowDelta` rows, so the
/// projected event is derived from exactly the fields Local uses: canonical
/// client/remote addresses, both ports, protocol, direction, event and start
/// time, Internet scope, and the resolved device identity. `known_device`
/// decides identity exactly like the Local projection: only MACs that belong to
/// a registered device contribute a `DeviceId`; every other flow stays
/// `DeviceId::UNIDENTIFIED`. Non-Internet and zero-byte flows are skipped.
#[must_use]
pub fn clickhouse_behavior_changes(
    gateway_id: GatewayId,
    flows: &[FlowDelta],
    attributions: &[FlowAttribution],
    sent_at_ms: u64,
    received_at_ms: u64,
    limit: usize,
    known_device: impl Fn(&[u8]) -> bool,
) -> BehaviorChanges {
    let mut changes = BehaviorChanges::new(limit);
    let default = FlowAttribution::default();
    for (index, flow) in flows.iter().enumerate() {
        if flow.upload_bytes == 0 && flow.download_bytes == 0 {
            continue;
        }
        if flow.scope != FlowScope::Internet as i32 {
            continue;
        }
        let (Some(client_ip), Some(remote_ip)) = (
            parse_flow_ip(&flow.client_ip),
            parse_flow_ip(&flow.remote_ip),
        ) else {
            continue;
        };
        let (Ok(protocol), Ok(client_port), Ok(remote_port)) = (
            u8::try_from(flow.protocol),
            u16::try_from(flow.client_port),
            u16::try_from(flow.remote_port),
        ) else {
            continue;
        };
        let attribution = attributions.get(index).unwrap_or(&default);
        let device_id = if known_device(&flow.client_mac) {
            DeviceId(crate::clickhouse::behavior_device_id(&flow.client_mac))
        } else {
            DeviceId::UNIDENTIFIED
        };
        let Some(event_at_ms) = i64::try_from(nonzero_or(flow.last_seen_unix_ms, sent_at_ms)).ok()
        else {
            continue;
        };
        changes.push(BehaviorChange {
            session: FlowSessionKey {
                gateway_id,
                ip_version: if client_ip.is_ipv4() {
                    IpVersion::V4
                } else {
                    IpVersion::V6
                },
                protocol,
                client_ip,
                client_port,
                remote_ip,
                remote_port,
                direction: Direction::try_from(flow.direction).unwrap_or(Direction::Unspecified),
                started_at_ms: nonzero_or(flow.first_seen_unix_ms, received_at_ms),
            },
            minute_ms: crate::archive::Tier::Minute.floor(event_at_ms),
            before: None,
            after: Some(InternetSlice {
                device_id,
                application_id: ApplicationId(crate::clickhouse::behavior_application_id(
                    &attribution.application_id,
                )),
                is_unknown: !FlowAttribution::known_dimension(&attribution.application_id),
            }),
            upload: flow.upload_bytes,
            download: flow.download_bytes,
        });
    }
    changes
}

fn parse_flow_ip(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes {
        [a, b, c, d] => Some(std::net::IpAddr::from([*a, *b, *c, *d])),
        bytes if bytes.len() == 16 => <[u8; 16]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        _ => None,
    }
}

fn nonzero_or(value: u64, fallback: u64) -> u64 {
    if value == 0 { fallback } else { value }
}

impl TrafficEngine {
    /// Capture only changes applied by the supplied write, after journal
    /// admission and deduplication. No recovery replay or checkpoint persists
    /// the tap. Publish only on success, outside the writer lock. A missing
    /// projection means that continuity cannot be guaranteed.
    pub fn capture_behavior_changes<T>(
        &mut self,
        limit: usize,
        write: impl FnOnce(&mut Self) -> T,
    ) -> (T, Option<BehaviorChanges>) {
        if let Some(projection) = &mut self.projection {
            projection.traffic.behavior = Some(Box::new(BehaviorChanges {
                limit,
                ..BehaviorChanges::default()
            }));
        }
        let result = write(self);
        let changes = self
            .projection
            .as_mut()
            .and_then(|p| p.traffic.behavior.take());
        (result, changes.map(|changes| *changes))
    }
}
