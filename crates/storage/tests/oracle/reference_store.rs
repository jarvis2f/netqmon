use std::collections::{BTreeMap, HashMap};

use netqmon_storage::engine::{FlowSessionFact, FlowSessionKey, TrafficFact};
use netqmon_storage::query::{Dimension, FactKey, FactRow, TimeWindow};

/// Independent in-memory oracle reference store built solely on public
/// `netqmon_storage` types.
#[derive(Default)]
pub(crate) struct ReferenceStore {
    facts: Vec<TrafficFact>,
    sessions: HashMap<FlowSessionKey, FlowSessionFact>,
}

impl ReferenceStore {
    pub(crate) fn append_facts(&mut self, facts: &[TrafficFact]) -> Result<(), String> {
        for fact in facts {
            let width = i64::from(fact.bucket_ms);
            if width <= 0
                || fact.bucket_start_ms % width != 0
                || fact.bucket_start_ms.checked_add(width).is_none()
            {
                return Err(format!(
                    "invalid fact bucket at {} ms with width {} ms",
                    fact.bucket_start_ms, fact.bucket_ms
                ));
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

    pub(crate) fn append_sessions(&mut self, sessions: &[FlowSessionFact]) {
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
    }

    pub(crate) fn query_facts(
        &self,
        window: TimeWindow,
        dimension: Dimension,
    ) -> Result<Vec<FactRow>, String> {
        let buckets = window.from_ms..window.to_ms;
        let mut by_key = BTreeMap::new();
        for fact in self
            .facts
            .iter()
            .filter(|fact| buckets.contains(&fact.bucket_start_ms))
        {
            let key = dimension_key(dimension, fact);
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
                    .ok_or_else(|| "reference store counter exceeds u64".to_owned())?;
            }
        }
        let mut rows: Vec<_> = by_key.into_values().collect();
        rows.sort_unstable_by_key(|row| {
            let total = u128::from(row.upload_bytes) + u128::from(row.download_bytes);
            (std::cmp::Reverse(total), row.key)
        });
        Ok(rows)
    }

    pub(crate) fn unique_session_count(&self, window: TimeWindow) -> Result<u64, String> {
        if window.from_ms >= window.to_ms {
            return Ok(0);
        }
        let from = i128::from(window.from_ms);
        let to = i128::from(window.to_ms);
        let count = self
            .sessions
            .values()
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
        u64::try_from(count).map_err(|_| "reference store session count exceeds u64".to_owned())
    }
}

fn has_traffic(upload_bytes: u64, download_bytes: u64, packets: u64) -> bool {
    upload_bytes > 0 || download_bytes > 0 || packets > 0
}

fn dimension_key(dimension: Dimension, fact: &TrafficFact) -> FactKey {
    match dimension {
        Dimension::Total => FactKey::Total,
        Dimension::Gateway => FactKey::Gateway(fact.gateway_id),
        Dimension::Scope => FactKey::Scope(fact.scope),
        Dimension::Direction => FactKey::Direction(fact.direction),
        Dimension::TransportProtocol => FactKey::TransportProtocol(fact.protocol),
        Dimension::IpVersion => FactKey::IpVersion(fact.ip_version),
        Dimension::Device => FactKey::Device(fact.device_id),
        Dimension::Application => FactKey::Application(fact.application_id),
        Dimension::Category => FactKey::Category(fact.category_id),
        Dimension::Organization => FactKey::Organization(fact.organization_id),
        Dimension::Protocol => FactKey::Protocol(fact.protocol_id),
        Dimension::ApplicationProtocol => {
            FactKey::ApplicationProtocol(fact.application_id, fact.protocol_id)
        }
        Dimension::Domain => FactKey::Domain(fact.domain_id),
        Dimension::Destination => FactKey::Destination(fact.remote_ip_id),
    }
}
