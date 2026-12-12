use super::*;
use crate::domain::normalize_domain;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FlowGroupSessionStats {
    pub flows: u64,
    pub last_seen_ms: Option<i64>,
    pub clients: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DestinationMetadata {
    pub domain: Option<String>,
    pub client_count: u64,
    pub application: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionDictMatch {
    Exact(u64),
    UnknownOrZero {
        unknown_id: Option<u64>,
        empty_id: Option<u64>,
    },
}

impl SessionDictMatch {
    #[must_use]
    pub fn matches(self, id: u64) -> bool {
        match self {
            Self::Exact(target) => id == target,
            Self::UnknownOrZero {
                unknown_id,
                empty_id,
            } => id == 0 || unknown_id == Some(id) || empty_id == Some(id),
        }
    }

    #[must_use]
    pub(crate) fn matches_any(self, sorted_ids: &[u64]) -> bool {
        match self {
            Self::Exact(target) => sorted_ids.binary_search(&target).is_ok(),
            Self::UnknownOrZero {
                unknown_id,
                empty_id,
            } => {
                sorted_ids.binary_search(&0).is_ok()
                    || unknown_id.is_some_and(|id| sorted_ids.binary_search(&id).is_ok())
                    || empty_id.is_some_and(|id| sorted_ids.binary_search(&id).is_ok())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionPageFilter {
    pub application_id: Option<SessionDictMatch>,
    pub protocol_id: Option<SessionDictMatch>,
    pub category_id: Option<SessionDictMatch>,
}

impl SessionPageFilter {
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.application_id.is_none() && self.protocol_id.is_none() && self.category_id.is_none()
    }

    #[must_use]
    pub fn matches_ids(self, application_id: u64, protocol_id: u64, category_id: u64) -> bool {
        self.application_id
            .is_none_or(|m| m.matches(application_id))
            && self.protocol_id.is_none_or(|m| m.matches(protocol_id))
            && self.category_id.is_none_or(|m| m.matches(category_id))
    }

    #[must_use]
    pub(crate) fn matches_dict_refs(self, refs: &ColdDictRefs) -> bool {
        self.application_id
            .is_none_or(|m| m.matches_any(&refs.application_ids))
            && self
                .protocol_id
                .is_none_or(|m| m.matches_any(&refs.protocol_ids))
            && self
                .category_id
                .is_none_or(|m| m.matches_any(&refs.category_ids))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionPageFilteredStats {
    pub parts_total: usize,
    pub parts_examined: usize,
    pub parts_skipped: usize,
    pub row_groups_decoded: usize,
    pub rows_decoded: usize,
    pub columns_projected_max: usize,
}

/// Bounded work observed while scanning one client's sessions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionClientScanStats {
    pub parts_total: usize,
    pub parts_examined: usize,
    pub parts_skipped: usize,
    pub row_groups_decoded: usize,
    pub rows_decoded: usize,
    pub rows_matched: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppClassificationSummary {
    pub last_seen_at_ms: u64,
    pub confidence: f64,
    pub reason: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecognitionSessionGroup {
    pub application_id: ApplicationId,
    pub protocol_id: ProtocolId,
    pub domain_id: DomainId,
    pub has_domain_application_evidence: bool,
    pub has_ndpi_application_evidence: bool,
    pub unmatched_ndpi: Vec<String>,
    pub count: u64,
}

#[derive(Debug)]
pub struct RecognitionSessionSummary {
    pub groups: Vec<RecognitionSessionGroup>,
    /// First millisecond covered completely within the requested window, or its
    /// exclusive end when the covered interval is empty.
    pub coverage_from: u64,
    /// Whether the visible coverage is incomplete, whether because of retention
    /// clipping or because the scan deadline was reached.
    pub recognition_truncated: bool,
    /// Whether the scan stopped at an exhausted budget deadline. Unlike
    /// retention clipping, a later scan may cover the remaining sessions.
    pub deadline_hit: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct FlowSessionRecord<'a> {
    pub fact: &'a FlowSessionFact,
    pub attribution: &'a FlowAttribution,
    pub path_type: i32,
    pub nat: i32,
    pub source_segment: &'a str,
    pub destination_segment: &'a str,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OwnedSessionRecord {
    pub fact: FlowSessionFact,
    pub attribution: FlowAttribution,
    pub path_type: i32,
    pub nat: i32,
    pub source_segment: String,
    pub destination_segment: String,
    pub contributions: Option<Vec<TrafficFact>>,
}

impl OwnedSessionRecord {
    /// Clone one borrowed session record.
    #[must_use]
    pub(crate) fn from_record(record: FlowSessionRecord<'_>) -> Self {
        Self {
            fact: record.fact.clone(),
            attribution: record.attribution.clone(),
            path_type: record.path_type,
            nat: record.nat,
            source_segment: record.source_segment.to_owned(),
            destination_segment: record.destination_segment.to_owned(),
            contributions: None,
        }
    }

    #[must_use]
    pub fn as_record(&self) -> FlowSessionRecord<'_> {
        FlowSessionRecord {
            fact: &self.fact,
            attribution: &self.attribution,
            path_type: self.path_type,
            nat: self.nat,
            source_segment: &self.source_segment,
            destination_segment: &self.destination_segment,
        }
    }

    pub(super) fn from_hot(session: &Session) -> Self {
        let contributions = (!session.contributions.0.is_empty()).then(|| {
            session
                .contributions
                .0
                .iter()
                .map(|(key, value)| key.fact(value.total, Tier::Minute, key.minute_start_ms))
                .collect()
        });
        Self {
            fact: session.fact.clone(),
            attribution: session.attribution.clone(),
            path_type: session.path_type,
            nat: session.nat,
            source_segment: session.source_segment.clone(),
            destination_segment: session.destination_segment.clone(),
            contributions,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionCountsSummary {
    pub hot_len: u64,
    pub hot_active: u64,
    pub cold_total_rows: u64,
    pub total_sessions: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionCommitStage {
    /// Failed before committing any retention watermark or checkpoint.
    /// External policy stores (such as SQLite) may safely roll back.
    PreCommit,
    /// A retention publication is visible or its commit status requires
    /// recovery. External policy stores must keep the policy and retry.
    PostCommit,
}

#[derive(Debug)]
pub struct MaintainRetentionError {
    pub stage: RetentionCommitStage,
    pub error: io::Error,
}

impl std::fmt::Display for MaintainRetentionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.stage, self.error)
    }
}

impl std::error::Error for MaintainRetentionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

pub(super) struct AdmissionCheckpoint {
    pub(super) previous: Option<u64>,
    pub(super) cutoff: i64,
    pub(super) evicted_sessions: Vec<FlowSessionKey>,
}

#[derive(Clone, Copy, Debug)]
pub struct InsightRow {
    pub key: InsightKey,
    pub counts: InsightCounts,
    pub minute_start_ms: i64,
}

#[derive(Clone, Debug)]
pub struct InsightWindow {
    pub rows: Vec<InsightRow>,
    pub evicted_buckets: u64,
    pub evicted_rows: u64,
    pub skipped_corrections: u64,
    pub truncated: bool,
}

#[derive(Deserialize, Serialize)]
pub(super) enum Event {
    Batch {
        gateway: String,
        boot: String,
        sent_at_ms: u64,
        devices: Vec<String>,
        flows: Vec<Flow>,
    },
    Evidence {
        gateway: String,
        flow: Box<Flow>,
    },
}

impl Event {
    pub(super) fn dictionary_values(&self) -> HashSet<(DictionaryKind, String)> {
        let mut values = HashSet::new();
        let (gateway, flows) = match self {
            Self::Batch {
                gateway,
                boot,
                devices,
                flows,
                ..
            } => {
                values.insert((Boot, boot.clone()));
                values.extend(devices.iter().cloned().map(|device| (Device, device)));
                (gateway, flows.as_slice())
            }
            Self::Evidence { gateway, flow } => (gateway, std::slice::from_ref(flow.as_ref())),
        };
        values.insert((Gateway, gateway.clone()));
        values.extend(
            [Application, Category, Organization, Protocol]
                .map(|kind| (kind, "unknown".to_owned())),
        );
        for flow in flows {
            values.insert((RemoteIp, flow.remote_ip.to_string()));
            if !flow.policy_flow_id.is_empty() {
                values.insert((PolicyFlow, flow.policy_flow_id.clone()));
            }
            let attr = &flow.attribution;
            values.extend([
                (Application, attr.application_id.clone()),
                (Category, attr.category_id.clone()),
                (Organization, attr.organization_id.clone()),
                (Protocol, attr.protocol_id.clone()),
            ]);
            if let Some(domain) = attr.domain.as_deref().and_then(normalize_domain) {
                // Hard guard: only canonical, non-address domain values enter
                // the Domain dictionary. The collector normalizes first; this
                // protects against any other writer.
                values.insert((Domain, domain));
            }
        }
        values
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Flow {
    pub(super) protocol: u8,
    pub(super) client_ip: IpAddr,
    pub(super) client_port: u16,
    pub(super) remote_ip: IpAddr,
    pub(super) remote_port: u16,
    pub(super) direction: i32,
    pub(super) scope: i32,
    pub(super) lifecycle: i32,
    pub(super) started_at_ms: u64,
    pub(super) last_seen_at_ms: u64,
    pub(super) mac: Vec<u8>,
    pub(super) policy_flow_id: String,
    pub(super) upload_bytes: u64,
    pub(super) download_bytes: u64,
    pub(super) packets: u64,
    pub(super) attribution: FlowAttribution,
    #[serde(default)]
    pub(super) path_type: i32,
    #[serde(default)]
    pub(super) nat: i32,
    #[serde(default)]
    pub(super) source_segment: String,
    #[serde(default)]
    pub(super) destination_segment: String,
}

impl Flow {
    pub(super) fn is_zero_traffic_end(&self) -> bool {
        self.lifecycle == FlowLifecycle::Ended as i32
            && !has_traffic(self.upload_bytes, self.download_bytes, self.packets)
    }

    pub(super) fn new(flow: &FlowDelta, attribution: &FlowAttribution) -> io::Result<Self> {
        let client_ip = parse_ip(&flow.client_ip)?;
        let remote_ip = parse_ip(&flow.remote_ip)?;
        let version = if client_ip.is_ipv4() { 4 } else { 6 };
        if client_ip.is_ipv4() != remote_ip.is_ipv4() || flow.ip_version != version {
            return Err(invalid("flow IP address and version mismatch"));
        }
        Direction::try_from(flow.direction).map_err(invalid)?;
        FlowScope::try_from(flow.scope).map_err(invalid)?;
        FlowLifecycle::try_from(flow.lifecycle).map_err(invalid)?;
        if [
            attribution.confidence,
            attribution.application_confidence,
            attribution.organization_confidence,
            attribution.protocol_confidence,
        ]
        .iter()
        .any(|score| !score.is_finite())
        {
            return Err(invalid("attribution confidence must be finite"));
        }
        // Storage boundary guard: a domain persisted as a fact must also be a
        // valid Domain dictionary entry. Invalid candidates are dropped rather
        // than stored, keeping collector evidence (application/protocol) intact.
        let mut attribution = attribution.clone();
        attribution.domain = attribution.domain.as_deref().and_then(normalize_domain);
        Ok(Self {
            protocol: u8::try_from(flow.protocol).map_err(invalid)?,
            client_ip,
            client_port: u16::try_from(flow.client_port).map_err(invalid)?,
            remote_ip,
            remote_port: u16::try_from(flow.remote_port).map_err(invalid)?,
            direction: flow.direction,
            scope: flow.scope,
            lifecycle: flow.lifecycle,
            started_at_ms: flow.first_seen_unix_ms,
            last_seen_at_ms: flow.last_seen_unix_ms,
            mac: flow.client_mac.clone(),
            policy_flow_id: flow.policy_flow_id.clone(),
            upload_bytes: flow.upload_bytes,
            download_bytes: flow.download_bytes,
            packets: flow.packets,
            attribution,
            path_type: flow.path_type,
            nat: flow.nat,
            source_segment: flow.source_segment.clone(),
            destination_segment: flow.destination_segment.clone(),
        })
    }

    pub(super) fn key(
        &self,
        gateway_id: GatewayId,
        received_at_ms: u64,
    ) -> io::Result<FlowSessionKey> {
        Ok(FlowSessionKey {
            gateway_id,
            ip_version: if self.client_ip.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            },
            protocol: self.protocol,
            client_ip: self.client_ip,
            client_port: self.client_port,
            remote_ip: self.remote_ip,
            remote_port: self.remote_port,
            direction: Direction::try_from(self.direction).map_err(invalid)?,
            started_at_ms: nonzero_or(self.started_at_ms, received_at_ms),
        })
    }

    pub(super) fn event_at_ms(&self, sent_at_ms: u64) -> io::Result<i64> {
        i64::try_from(nonzero_or(self.last_seen_at_ms, sent_at_ms)).map_err(invalid)
    }

    pub(super) fn traffic(&self) -> [u64; 3] {
        [self.upload_bytes, self.download_bytes, self.packets]
    }
}

/// Format the stable session identifier used by flow responses and cursors.
pub fn session_id_string(key: &FlowSessionKey, gateway: &str) -> String {
    pub(super) fn octets(ip: IpAddr, buffer: &mut [u8; 16]) -> &[u8] {
        match ip {
            IpAddr::V4(ip) => {
                buffer[..4].copy_from_slice(&ip.octets());
                &buffer[..4]
            }
            IpAddr::V6(ip) => {
                *buffer = ip.octets();
                buffer
            }
        }
    }
    let mut client_buffer = [0; 16];
    let mut remote_buffer = [0; 16];
    let client_ip = octets(key.client_ip, &mut client_buffer);
    let remote_ip = octets(key.remote_ip, &mut remote_buffer);
    format!(
        "{}:{}:{}:{:x?}:{}:{:x?}:{}:{}:{}",
        gateway,
        key.ip_version as i32,
        i32::from(key.protocol),
        client_ip,
        i32::from(key.client_port),
        remote_ip,
        i32::from(key.remote_port),
        key.direction as i32,
        key.started_at_ms
    )
}

pub(super) fn parse_session_id(id: &str) -> Option<(&str, FlowSessionKey)> {
    pub(super) fn parse_hex_ip(text: &str, expected_v4: bool) -> Option<IpAddr> {
        let inner = text.strip_prefix('[')?.strip_suffix(']')?;
        let expected_len = if expected_v4 { 4 } else { 16 };
        let mut octets = [0u8; 16];
        let mut count = 0usize;
        for part in inner.split(", ") {
            if count >= expected_len || part.is_empty() || part.len() > 2 {
                return None;
            }
            octets[count] = u8::from_str_radix(part, 16).ok()?;
            count += 1;
        }
        if count != expected_len {
            return None;
        }
        if expected_v4 {
            Some(IpAddr::V4(Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )))
        } else {
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
    }

    let (rest, started_at_str) = id.rsplit_once(':')?;
    let (rest, direction_str) = rest.rsplit_once(':')?;
    let (rest, remote_port_str) = rest.rsplit_once(':')?;
    let (rest, remote_ip_str) = rest.rsplit_once(':')?;
    let (rest, client_port_str) = rest.rsplit_once(':')?;
    let (rest, client_ip_str) = rest.rsplit_once(':')?;
    let (rest, protocol_str) = rest.rsplit_once(':')?;
    let (gateway, ip_version_str) = rest.rsplit_once(':')?;

    let ip_version = match ip_version_str {
        "4" => IpVersion::V4,
        "6" => IpVersion::V6,
        _ => return None,
    };
    let is_v4 = ip_version == IpVersion::V4;
    let protocol = protocol_str.parse::<u8>().ok()?;
    let client_ip = parse_hex_ip(client_ip_str, is_v4)?;
    let client_port = client_port_str.parse::<u16>().ok()?;
    let remote_ip = parse_hex_ip(remote_ip_str, is_v4)?;
    let remote_port = remote_port_str.parse::<u16>().ok()?;
    let direction_num = direction_str.parse::<i32>().ok()?;
    let direction = Direction::try_from(direction_num).ok()?;
    let started_at_ms = started_at_str.parse::<u64>().ok()?;

    let key = FlowSessionKey {
        gateway_id: GatewayId(0),
        ip_version,
        protocol,
        client_ip,
        client_port,
        remote_ip,
        remote_port,
        direction,
        started_at_ms,
    };
    if session_id_string(&key, gateway) != id {
        return None;
    }
    Some((gateway, key))
}
