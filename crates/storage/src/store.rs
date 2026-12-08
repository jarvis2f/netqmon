//! Traffic storage contract and in-memory reference implementation.

#[cfg(test)]
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;

use netqmon_protocol::v1::{Direction, FlowScope};

#[cfg(test)]
use crate::fact::FlowSessionKey;
use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, FlowSessionFact, GatewayId, IpVersion,
    OrganizationId, ProtocolId, RemoteIpId, TrafficFact,
};

/// Half-open Unix millisecond range. Equal or reversed bounds select no data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    pub from_ms: i64,
    pub to_ms: i64,
}

#[allow(dead_code)]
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

#[cfg(test)]
impl FactDimension {
    pub(crate) fn key(self, fact: &TrafficFact) -> FactKey {
        match self {
            Self::Total => FactKey::Total,
            Self::Gateway => FactKey::Gateway(fact.gateway_id),
            Self::Scope => FactKey::Scope(fact.scope),
            Self::Direction => FactKey::Direction(fact.direction),
            Self::TransportProtocol => FactKey::TransportProtocol(fact.protocol),
            Self::IpVersion => FactKey::IpVersion(fact.ip_version),
            Self::Device => FactKey::Device(fact.device_id),
            Self::Application => FactKey::Application(fact.application_id),
            Self::Category => FactKey::Category(fact.category_id),
            Self::Organization => FactKey::Organization(fact.organization_id),
            Self::Protocol => FactKey::Protocol(fact.protocol_id),
            Self::ApplicationProtocol => {
                FactKey::ApplicationProtocol(fact.application_id, fact.protocol_id)
            }
            Self::Domain => FactKey::Domain(fact.domain_id),
            Self::Destination => FactKey::Destination(fact.remote_ip_id),
        }
    }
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

#[cfg(test)]
impl FactRow {
    fn total_bytes(self) -> u128 {
        u128::from(self.upload_bytes) + u128::from(self.download_bytes)
    }
}

#[derive(Debug)]
pub enum StoreError {
    InvalidBucket {
        start_ms: i64,
        width_ms: i32,
    },
    CounterOverflow,
    #[allow(dead_code)]
    Backend(Box<dyn Error + Send + Sync>),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBucket { start_ms, width_ms } => {
                write!(
                    f,
                    "invalid fact bucket at {start_ms} ms with width {width_ms} ms"
                )
            }
            Self::CounterOverflow => f.write_str("traffic store counter exceeds u64"),
            Self::Backend(error) => write!(f, "traffic store backend: {error}"),
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Backend(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

pub trait TrafficStore {
    /// Append additive facts from accepted ingest batches. Each fact supplies the
    /// number of traffic-bearing deltas already combined into its counters.
    /// All-zero byte and packet facts are ignored. The caller deduplicates batches
    /// and supplies disjoint contributions when combining bucket widths.
    fn append_facts(&mut self, facts: &[TrafficFact]) -> Result<(), StoreError>;

    /// Upsert cumulative snapshots by session key. The greatest revision wins.
    /// Replaying an equal or older revision leaves the stored snapshot intact.
    fn append_sessions(&mut self, sessions: &[FlowSessionFact]) -> Result<(), StoreError>;

    /// Aggregate whole facts whose bucket starts fall in the window. Return one
    /// row per key in descending total-byte order, breaking ties by ascending key.
    fn query_facts(
        &self,
        window: TimeWindow,
        dim: FactDimension,
    ) -> Result<Vec<FactRow>, StoreError>;

    /// Count each traffic-bearing session key once if its observed span (start
    /// through last seen, inclusive) intersects the half-open query window.
    fn unique_session_count(&self, window: TimeWindow) -> Result<u64, StoreError>;

    /// Flush previous appends to the backend's durability boundary. Appends
    /// are queryable before flush. A repeated flush adds no contributions.
    fn flush(&mut self) -> Result<(), StoreError>;
}

/// In-process reference store. Successful writes are immediately visible and
/// flush has no work to do.
#[cfg(test)]
#[derive(Default)]
pub struct InMemoryStore {
    facts: Vec<TrafficFact>,
    sessions: HashMap<FlowSessionKey, FlowSessionFact>,
}

#[cfg(test)]
impl TrafficStore for InMemoryStore {
    fn append_facts(&mut self, facts: &[TrafficFact]) -> Result<(), StoreError> {
        for fact in facts {
            let width = i64::from(fact.bucket_ms);
            if width <= 0
                || fact.bucket_start_ms % width != 0
                || fact.bucket_start_ms.checked_add(width).is_none()
            {
                return Err(StoreError::InvalidBucket {
                    start_ms: fact.bucket_start_ms,
                    width_ms: fact.bucket_ms,
                });
            }
        }
        self.facts.extend(
            facts
                .iter()
                .filter(|fact| has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets))
                .cloned(),
        );
        Ok(())
    }

    fn append_sessions(&mut self, sessions: &[FlowSessionFact]) -> Result<(), StoreError> {
        for session in sessions {
            use std::collections::hash_map::Entry;
            match self.sessions.entry(session.key) {
                Entry::Vacant(entry) => {
                    entry.insert(session.clone());
                }
                Entry::Occupied(mut entry) if session.revision > entry.get().revision => {
                    entry.insert(session.clone());
                }
                Entry::Occupied(_) => {}
            }
        }
        Ok(())
    }

    fn query_facts(
        &self,
        window: TimeWindow,
        dim: FactDimension,
    ) -> Result<Vec<FactRow>, StoreError> {
        let buckets = window.from_ms..window.to_ms;
        let mut by_key = BTreeMap::new();
        for fact in self
            .facts
            .iter()
            .filter(|fact| buckets.contains(&fact.bucket_start_ms))
        {
            let key = dim.key(fact);
            let row = by_key.entry(key).or_insert(FactRow {
                key,
                upload_bytes: 0,
                download_bytes: 0,
                packets: 0,
                flow_count: 0,
            });
            for (total, contribution) in [
                (&mut row.upload_bytes, fact.upload_bytes),
                (&mut row.download_bytes, fact.download_bytes),
                (&mut row.packets, fact.packets),
                (&mut row.flow_count, fact.flow_count),
            ] {
                *total = total
                    .checked_add(contribution)
                    .ok_or(StoreError::CounterOverflow)?;
            }
        }
        let mut rows: Vec<_> = by_key.into_values().collect();
        rows.sort_unstable_by_key(|row| (std::cmp::Reverse(row.total_bytes()), row.key));
        Ok(rows)
    }

    fn unique_session_count(&self, window: TimeWindow) -> Result<u64, StoreError> {
        count_sessions(window, self.sessions.values())
    }

    fn flush(&mut self) -> Result<(), StoreError> {
        Ok(())
    }
}

pub(crate) fn count_sessions<'a>(
    window: TimeWindow,
    sessions: impl Iterator<Item = &'a FlowSessionFact>,
) -> Result<u64, StoreError> {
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
    u64::try_from(count).map_err(|_| StoreError::CounterOverflow)
}

pub(crate) fn has_traffic(upload_bytes: u64, download_bytes: u64, packets: u64) -> bool {
    upload_bytes > 0 || download_bytes > 0 || packets > 0
}

#[cfg(test)]
mod tests;
