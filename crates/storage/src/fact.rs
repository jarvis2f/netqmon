//! Logical facts for V2 traffic aggregation and session history.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use netqmon_protocol::v1::{Direction, FlowLifecycle, FlowScope};

macro_rules! stable_id {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
            pub struct $name(pub u64);
        )+
    };
}

stable_id!(
    GatewayId,
    DeviceId,
    ApplicationId,
    CategoryId,
    OrganizationId,
    ProtocolId,
    DomainId,
    RemoteIpId,
    BootId,
    PolicyFlowId,
);

impl DeviceId {
    /// Traffic without a device identity still contributes to traffic totals.
    pub const UNIDENTIFIED: Self = Self(0);
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

/// Aggregated delta contributions for one time bucket and dimension tuple.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrafficFact {
    pub gateway_id: GatewayId,
    pub scope: FlowScope,
    pub direction: Direction,
    /// IANA transport protocol number, for example 6 for TCP or 17 for UDP.
    pub protocol: u8,
    pub ip_version: IpVersion,
    pub device_id: DeviceId,
    /// Original application attribution, including the dictionary's `unknown` value.
    pub application_id: ApplicationId,
    pub category_id: CategoryId,
    pub organization_id: OrganizationId,
    /// Classified application-layer protocol, independent of the application.
    pub protocol_id: ProtocolId,
    pub domain_id: DomainId,
    /// Dictionary entry for the canonical destination IP text.
    pub remote_ip_id: RemoteIpId,
    /// Sum of upload byte deltas. Unspecified direction is accounted here.
    pub upload_bytes: u64,
    /// Sum of download byte deltas.
    pub download_bytes: u64,
    /// Sum of packet deltas, without an upload/download split.
    pub packets: u64,
    /// Count of deltas carrying traffic (nonzero bytes or packets). Zero-byte,
    /// zero-packet lifecycle events contribute zero. Unique sessions use the
    /// independent session key.
    pub flow_count: u64,
    /// Unix milliseconds, aligned to the bucket width using event time.
    pub bucket_start_ms: i64,
    /// Positive bucket width in milliseconds. The bucket covers a half-open interval.
    pub bucket_ms: i32,
}

/// Identity of one flow lifetime. Both `gateway_id` and `started_at_ms` are
/// part of the key, so tuple reuse across gateways or lifetimes stays distinct.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct FlowSessionKey {
    pub gateway_id: GatewayId,
    pub ip_version: IpVersion,
    /// IANA transport protocol number.
    pub protocol: u8,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub direction: Direction,
    /// Unix milliseconds at the start of this lifetime.
    pub started_at_ms: u64,
}

/// Optional link to an agent policy flow, scoped by the session's gateway
/// and this boot ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyFlowRef {
    pub boot_id: BootId,
    pub flow_id: PolicyFlowId,
}

/// A cumulative snapshot of one session. Counts from successive revisions of
/// the same key describe the same lifetime and cannot be added together.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowSessionFact {
    pub key: FlowSessionKey,
    pub policy_flow: Option<PolicyFlowRef>,
    pub scope: FlowScope,
    /// Most recent observation in Unix milliseconds.
    pub last_seen_at_ms: u64,
    /// End time in Unix milliseconds, if the end has been recorded.
    pub ended_at_ms: Option<u64>,
    pub lifecycle: FlowLifecycle,
    pub device_id: DeviceId,
    pub application_id: ApplicationId,
    pub category_id: CategoryId,
    pub organization_id: OrganizationId,
    pub protocol_id: ProtocolId,
    pub domain_id: DomainId,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    /// Version of the snapshot for this session key.
    pub revision: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_key_distinguishes_gateways_and_reused_tuples() {
        let key = FlowSessionKey {
            gateway_id: GatewayId(1),
            ip_version: IpVersion::V4,
            protocol: 6,
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 12345,
            remote_ip: "198.51.100.20".parse().unwrap(),
            remote_port: 443,
            direction: Direction::Upload,
            started_at_ms: 1_000,
        };
        let other_gateway = FlowSessionKey {
            gateway_id: GatewayId(2),
            ..key
        };
        let reused_tuple = FlowSessionKey {
            started_at_ms: 2_000,
            ..key
        };

        assert_eq!(
            std::collections::HashSet::from([key, other_gateway, reused_tuple]).len(),
            3
        );
    }
}
