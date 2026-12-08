//! Shared traffic query dimensions, keys, windows, and row counters.

use std::io;

use netqmon_protocol::v1::{Direction, FlowScope};

use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, FlowSessionFact, GatewayId, IpVersion,
    OrganizationId, ProtocolId, RemoteIpId,
};

/// Half-open Unix millisecond range. Equal or reversed bounds select no data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub from_ms: i64,
    pub to_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FactDimension {
    Total,
    Gateway,
    Scope,
    Direction,
    TransportProtocol,
    IpVersion,
    Device,
    Application,
    Category,
    Organization,
    Protocol,
    ApplicationProtocol,
    Domain,
    Destination,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum FactKey {
    Total,
    Gateway(GatewayId),
    Scope(FlowScope),
    Direction(Direction),
    TransportProtocol(u8),
    IpVersion(IpVersion),
    Device(DeviceId),
    Application(ApplicationId),
    Category(CategoryId),
    Organization(OrganizationId),
    Protocol(ProtocolId),
    ApplicationProtocol(ApplicationId, ProtocolId),
    Domain(DomainId),
    Destination(RemoteIpId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FactRow {
    pub key: FactKey,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    /// Number of delta contributions carrying bytes or packets.
    pub flow_count: u64,
}

pub(crate) fn count_sessions<'a>(
    window: TimeWindow,
    sessions: impl Iterator<Item = &'a FlowSessionFact>,
) -> io::Result<u64> {
    if window.from_ms >= window.to_ms {
        return Ok(0);
    }
    let from = i128::from(window.from_ms);
    let to = i128::from(window.to_ms);
    let count = sessions
        .filter(|session| {
            i128::from(session.key.started_at_ms) < to
                && i128::from(session.last_seen_at_ms) >= from
                && has_traffic(
                    session.upload_bytes,
                    session.download_bytes,
                    session.packets,
                )
        })
        .count();
    u64::try_from(count).map_err(|_| io::Error::other("traffic session count exceeds u64"))
}

pub(crate) fn has_traffic(upload_bytes: u64, download_bytes: u64, packets: u64) -> bool {
    upload_bytes > 0 || download_bytes > 0 || packets > 0
}
