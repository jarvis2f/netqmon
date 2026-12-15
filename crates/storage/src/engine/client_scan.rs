//! Bounded, device-scoped session scans used by controller client detail views.
//!
//! Both scans project only the columns a client view needs, skip cold parts
//! that cannot contain the device, charge every decoded row, and suppress rows
//! superseded by hot or newer cold revisions.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use super::session_query::{hot_last_seen_iter, last_seen_sort_value};
use super::{
    DeviceId, DictionaryKind, FlowScope, OwnedSessionRecord, QueryError, SessionClientScanStats,
    SessionScanBudget, TrafficEngine, io,
};

/// One traffic-bearing session of a single client for association aggregates.
#[derive(Clone, Copy, Debug)]
pub struct ClientAssociationRecord<'a> {
    pub session_id: &'a str,
    pub first_seen_at_ms: u64,
    pub last_seen_at_ms: u64,
    pub protocol: u8,
    pub remote_port: u16,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub packets: u64,
    pub confidence: f64,
    pub application_id: &'a str,
    pub protocol_id: &'a str,
    pub category_id: &'a str,
    pub domain: Option<&'a str>,
    pub remote_ip: IpAddr,
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
enum FlowSource {
    Hot(OwnedSessionRecord),
    Cold {
        part: String,
        row_group: usize,
        row_offset: usize,
    },
}

#[derive(Clone, Debug)]
struct FlowEntry {
    last_seen_at_ms: u64,
    session_id: String,
    source: FlowSource,
}

impl PartialEq for FlowEntry {
    fn eq(&self, other: &Self) -> bool {
        self.session_id == other.session_id && self.last_seen_at_ms == other.last_seen_at_ms
    }
}

impl Eq for FlowEntry {}

impl PartialOrd for FlowEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for FlowEntry {
    /// Best-first: newest last-seen, then ascending session id.
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .last_seen_at_ms
            .cmp(&self.last_seen_at_ms)
            .then_with(|| self.session_id.cmp(&other.session_id))
    }
}

impl TrafficEngine {
    /// Visit one client's traffic-bearing sessions for association aggregates.
    ///
    /// Traverses the hot projection through its last-seen index and then the
    /// cold archive with the association column projection. Callers keep the
    /// aggregates they already built when the scan stops at its deadline.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required, the dictionary lacks a
    /// non-zero reference, or the scan exceeds its budget.
    #[allow(clippy::too_many_lines)]
    pub fn visit_client_associations(
        &self,
        budget: &SessionScanBudget,
        window: (u64, u64),
        device: DeviceId,
        scope: Option<FlowScope>,
        visit: &mut impl FnMut(ClientAssociationRecord<'_>) -> Result<(), QueryError>,
    ) -> Result<SessionClientScanStats, QueryError> {
        let projection = self.projection()?;
        let retained_from = self.sessions_retained_from_ms()?;
        let from = last_seen_sort_value(window.0).max(retained_from);
        let to = last_seen_sort_value(window.1);
        let mut stats = SessionClientScanStats::default();
        if from >= to {
            return Ok(stats);
        }
        // Any hot traffic-bearing session belonging to `device` or potentially
        // present in the cold archive (including one reattributed away from
        // `device`) can supersede a cold row for `device`.
        let hot_ids: HashSet<std::sync::Arc<str>> = projection
            .sessions
            .values()
            .filter(|session| {
                session.has_traffic()
                    && (session.fact.device_id == device
                        || session.archived_revision.is_some()
                        || !session.archive_status_known)
            })
            .filter_map(|session| session.cursor_id.clone())
            .collect();
        for ((_, id), key) in hot_last_seen_iter(
            &projection.sessions_by_last_seen,
            from,
            Some(to),
            None,
            false,
        ) {
            let session = &projection.sessions[key];
            let record = session.record();
            budget.charge(record)?;
            budget.charge_rows(1)?;
            stats.rows_decoded += 1;
            let Some(id) = id.as_deref() else {
                continue;
            };
            if !session.has_traffic()
                || session.fact.device_id != device
                || scope.is_some_and(|scope| session.fact.scope != scope)
            {
                continue;
            }
            stats.rows_matched += 1;
            let attribution = &session.attribution;
            visit(ClientAssociationRecord {
                session_id: id,
                first_seen_at_ms: session.fact.key.started_at_ms,
                last_seen_at_ms: session.fact.last_seen_at_ms,
                protocol: session.fact.key.protocol,
                remote_port: session.fact.key.remote_port,
                upload_bytes: session.fact.upload_bytes,
                download_bytes: session.fact.download_bytes,
                packets: session.fact.packets,
                confidence: attribution.confidence,
                application_id: &attribution.application_id,
                protocol_id: &attribution.protocol_id,
                category_id: &attribution.category_id,
                domain: attribution.domain.as_deref(),
                remote_ip: session.fact.key.remote_ip,
            })?;
        }
        let Some(archive) = self.session_archive.as_ref() else {
            return Ok(stats);
        };
        // Pin the cold manifest before scanning cold Parquet files.
        let Some(snapshot) = archive.pin_for_query()? else {
            return Ok(stats);
        };
        let scope_code = scope.map(|scope| u8::try_from(scope as i32).unwrap_or(u8::MAX));
        let cold = archive.visit_client_associations_in_snapshot(
            &snapshot,
            from,
            to,
            device.0,
            scope_code,
            &hot_ids,
            budget,
            &mut |row| {
                let application_id = self.resolve_required(
                    DictionaryKind::Application,
                    row.application_id,
                    "unknown",
                )?;
                let protocol_id =
                    self.resolve_required(DictionaryKind::Protocol, row.protocol_id, "unknown")?;
                let category_id =
                    self.resolve_required(DictionaryKind::Category, row.category_id, "unknown")?;
                let domain = if row.domain_id == 0 {
                    None
                } else {
                    Some(self.resolve_required(DictionaryKind::Domain, row.domain_id, "")?)
                };
                let remote_ip = crate::cold::bytes_to_ip(row.ip_version, row.remote_ip)?;
                visit(ClientAssociationRecord {
                    session_id: row.session_id,
                    first_seen_at_ms: u64::try_from(row.started_at_ms).unwrap_or_default(),
                    last_seen_at_ms: u64::try_from(row.last_seen_at_ms).unwrap_or_default(),
                    protocol: row.protocol,
                    remote_port: row.remote_port,
                    upload_bytes: row.upload_bytes,
                    download_bytes: row.download_bytes,
                    packets: row.packets,
                    confidence: row.confidence,
                    application_id,
                    protocol_id,
                    category_id,
                    domain,
                    remote_ip,
                })
            },
        )?;
        stats.parts_total = cold.parts_total;
        stats.parts_examined = cold.parts_examined;
        stats.parts_skipped = cold.parts_skipped;
        stats.row_groups_decoded = cold.row_groups_decoded;
        stats.rows_decoded += cold.rows_decoded;
        stats.rows_matched += cold.rows_matched;
        Ok(stats)
    }

    /// Return one page of a client's traffic-bearing sessions in
    /// `(last_seen desc, session_id asc)` order.
    ///
    /// Selects the page with a bounded top-k over lightweight projected keys and
    /// materializes only the selected cold rows. `offset + limit` must stay
    /// within the query page bound enforced by the caller.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required, the dictionary lacks a
    /// non-zero reference, or the scan exceeds its budget.
    #[allow(clippy::too_many_lines)]
    pub fn client_flow_page(
        &self,
        budget: &SessionScanBudget,
        window: (u64, u64),
        device: DeviceId,
        scope: Option<FlowScope>,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<OwnedSessionRecord>, SessionClientScanStats), QueryError> {
        let mut stats = SessionClientScanStats::default();
        if limit == 0 {
            return Ok((Vec::new(), stats));
        }
        let capacity = offset.saturating_add(limit);
        let projection = self.projection()?;
        let retained_from = self.sessions_retained_from_ms()?;
        let from = last_seen_sort_value(window.0).max(retained_from);
        let to = last_seen_sort_value(window.1);
        if from >= to {
            return Ok((Vec::new(), stats));
        }
        // Any hot traffic-bearing session belonging to `device` or potentially
        // present in the cold archive (including one reattributed away from
        // `device`) can supersede a cold row for `device`.
        let hot_ids: HashSet<std::sync::Arc<str>> = projection
            .sessions
            .values()
            .filter(|session| {
                session.has_traffic()
                    && (session.fact.device_id == device
                        || session.archived_revision.is_some()
                        || !session.archive_status_known)
            })
            .filter_map(|session| session.cursor_id.clone())
            .collect();
        let mut entries: BTreeSet<FlowEntry> = BTreeSet::new();
        for ((_, id), key) in hot_last_seen_iter(
            &projection.sessions_by_last_seen,
            from,
            Some(to),
            None,
            true,
        ) {
            let session = &projection.sessions[key];
            let record = session.record();
            budget.charge(record)?;
            budget.charge_rows(1)?;
            stats.rows_decoded += 1;
            if entries.len() >= capacity
                && entries
                    .last()
                    .is_some_and(|worst| record.fact.last_seen_at_ms < worst.last_seen_at_ms)
            {
                break;
            }
            let Some(id) = id.as_deref() else {
                continue;
            };
            if !session.has_traffic()
                || session.fact.device_id != device
                || scope.is_some_and(|scope| session.fact.scope != scope)
            {
                continue;
            }
            stats.rows_matched += 1;
            insert_bounded(
                &mut entries,
                capacity,
                FlowEntry {
                    last_seen_at_ms: record.fact.last_seen_at_ms,
                    session_id: id.to_owned(),
                    source: FlowSource::Hot(OwnedSessionRecord::from_record(record)),
                },
            );
        }
        if let Some(archive) = self.session_archive.as_ref() {
            let snapshot = archive.pin_for_query()?;
            if let Some(snapshot) = snapshot {
                let scope_code = scope.map(|scope| u8::try_from(scope as i32).unwrap_or(u8::MAX));
                let entries = std::cell::RefCell::new(entries);
                let cold = archive.scan_client_flow_keys_in_snapshot(
                    &snapshot,
                    from,
                    to,
                    device.0,
                    scope_code,
                    &hot_ids,
                    budget,
                    &mut |part, row_group, row_offset, row| {
                        insert_bounded(
                            &mut entries.borrow_mut(),
                            capacity,
                            FlowEntry {
                                last_seen_at_ms: u64::try_from(row.last_seen_at_ms)
                                    .unwrap_or_default(),
                                session_id: row.session_id.to_owned(),
                                source: FlowSource::Cold {
                                    part: part.to_owned(),
                                    row_group,
                                    row_offset,
                                },
                            },
                        );
                        Ok(())
                    },
                    &mut |max_last_seen| {
                        let entries = entries.borrow();
                        entries.len() >= capacity
                            && entries.last().is_some_and(|worst| {
                                u64::try_from(max_last_seen).unwrap_or_default()
                                    < worst.last_seen_at_ms
                            })
                    },
                )?;
                stats.parts_total = cold.parts_total;
                stats.parts_examined = cold.parts_examined;
                stats.parts_skipped = cold.parts_skipped;
                stats.row_groups_decoded = cold.row_groups_decoded;
                stats.rows_decoded += cold.rows_decoded;
                stats.rows_matched += cold.rows_matched;
                let entries = entries.into_inner();
                let ordered: Vec<FlowEntry> =
                    entries.into_iter().skip(offset).take(limit).collect();
                return Ok((
                    self.materialize_client_flow_entries(ordered, budget)?,
                    stats,
                ));
            }
        }
        let ordered: Vec<FlowEntry> = entries.into_iter().skip(offset).take(limit).collect();
        Ok((
            self.materialize_client_flow_entries(ordered, budget)?,
            stats,
        ))
    }

    fn resolve_required(
        &self,
        kind: DictionaryKind,
        id: u64,
        zero: &'static str,
    ) -> Result<&str, QueryError> {
        if id == 0 {
            return Ok(zero);
        }
        self.ingest.resolve(kind, id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("missing {kind:?} dictionary entry {id}"),
            )
            .into()
        })
    }

    fn materialize_client_flow_entries(
        &self,
        entries: Vec<FlowEntry>,
        budget: &SessionScanBudget,
    ) -> Result<Vec<OwnedSessionRecord>, QueryError> {
        let mut groups: HashMap<(String, usize), Vec<(usize, usize)>> = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            if let FlowSource::Cold {
                part,
                row_group,
                row_offset,
            } = &entry.source
            {
                groups
                    .entry((part.clone(), *row_group))
                    .or_default()
                    .push((index, *row_offset));
            }
        }
        if groups.is_empty() {
            return Ok(entries
                .into_iter()
                .filter_map(|entry| match entry.source {
                    FlowSource::Hot(record) => Some(record),
                    FlowSource::Cold { .. } => None,
                })
                .collect());
        }
        let Some(archive) = self.session_archive.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cold session archive unavailable for a selected client flow row",
            )
            .into());
        };
        let mut materialized: HashMap<usize, OwnedSessionRecord> = HashMap::new();
        for ((part, row_group), mut selections) in groups {
            selections.sort_unstable_by_key(|(_, offset)| *offset);
            selections.dedup_by_key(|(_, offset)| *offset);
            let offsets: Vec<usize> = selections.iter().map(|(_, offset)| *offset).collect();
            let rows = archive.materialize_client_flow_rows(&part, row_group, &offsets, budget)?;
            for ((index, _), row) in selections.into_iter().zip(rows) {
                materialized.insert(index, Self::cold_session_to_owned(&self.ingest, row)?);
            }
        }
        let mut output = Vec::with_capacity(entries.len());
        for (index, entry) in entries.into_iter().enumerate() {
            match entry.source {
                FlowSource::Hot(record) => output.push(record),
                FlowSource::Cold { .. } => {
                    let record = materialized.remove(&index).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "selected client flow row was not materialized",
                        )
                    })?;
                    output.push(record);
                }
            }
        }
        Ok(output)
    }
}

fn insert_bounded(entries: &mut BTreeSet<FlowEntry>, capacity: usize, entry: FlowEntry) {
    if capacity == 0 {
        return;
    }
    entries.insert(entry);
    while entries.len() > capacity {
        entries.pop_last();
    }
}
