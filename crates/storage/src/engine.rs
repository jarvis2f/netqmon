//! Single-writer journal-backed V2 storage, independent of the collector.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::path::Path;
use std::sync::Arc;

use netqmon_protocol::v1::{Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch};
use serde::{Deserialize, Serialize};

use crate::aggregate::{AggregateError, Correction, Counter, FactRef, HotAggregator};
use crate::archive::{Archive, ArchiveState, TierLayout};
pub use crate::archive::{RoutedTraffic, Tier, TrafficRetention};
use crate::dedup::BatchIdentity;
pub use crate::dictionary::DictionaryKind;
use crate::dictionary::DictionaryKind::{
    Application, Boot, Category, Device, Domain, Gateway, Organization, PolicyFlow, Protocol,
    RemoteIp,
};
use crate::ingest::{AcceptOutcome, DurabilityPipeline};
use crate::journal::JournalRecord;
use crate::manifest::Snapshot;
use crate::query::{QueryError, SessionScanBudget};
use crate::store::{count_sessions, has_traffic};
use crate::{FlowAttribution, PersistDisposition};

pub use crate::fact::{
    ApplicationId, BootId, CategoryId, DeviceId, DomainId, FlowSessionFact, FlowSessionKey,
    GatewayId, IpVersion, OrganizationId, PolicyFlowId, PolicyFlowRef, ProtocolId, RemoteIpId,
    TrafficFact,
};
pub use crate::store::TimeWindow;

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

#[derive(Clone, Copy, Debug)]
pub struct FlowSessionRecord<'a> {
    pub fact: &'a FlowSessionFact,
    pub attribution: &'a FlowAttribution,
    pub path_type: i32,
    pub nat: i32,
    pub source_segment: &'a str,
    pub destination_segment: &'a str,
}

const FIRST_SEQ: u64 = 0;
const DEFAULT_CONTRIBUTION_LIMIT: usize = 4096;
/// Open sessions that go unseen for this long are considered stale and are
/// removed by maintenance. Thirty minutes is deliberately conservative: agents
/// emit lifecycle heartbeats far more often, while a shorter grace period could
/// drop genuinely idle long-lived flows.
const STALE_OPEN_GRACE_MS: u64 = 30 * 60 * 1_000;
/// Hard upper bound on retained session rows. Long-term trends live in the
/// minute/hour/day aggregates, so session detail beyond this is expendable.
const MAX_SESSIONS: usize = 200_000;
const CONTRIBUTION_LIMIT_FILE: &str = "session-contribution-limit.json";
const CONTRIBUTION_LIMIT_ENV: &str = "NETQMON_STORAGE_V2_MAX_SESSION_CONTRIBUTIONS";

fn contribution_limit(
    dir: &Path,
    configured: Result<String, std::env::VarError>,
    archived: Option<NonZeroUsize>,
) -> io::Result<NonZeroUsize> {
    let configured = match configured {
        Ok(value) => Some(value.parse::<NonZeroUsize>().map_err(invalid)?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(invalid(error)),
    };
    let stored = match fs::read(dir.join(CONTRIBUTION_LIMIT_FILE)) {
        Ok(contents) => Some(serde_json::from_slice(&contents)?),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if archived
        .zip(stored)
        .is_some_and(|(archive, file)| archive != file)
    {
        return Err(invalid(
            "archive and store session contribution limits differ",
        ));
    }

    // An existing archive or limit file fixes the policy for this store.
    let durable = archived.or(stored);
    if configured
        .zip(durable)
        .is_some_and(|(env, limit)| env != limit)
    {
        return Err(invalid(
            "configured session contribution limit differs from the durable store limit",
        ));
    }
    let limit = durable
        .or(configured)
        .unwrap_or(NonZeroUsize::new(DEFAULT_CONTRIBUTION_LIMIT).unwrap());
    if stored.is_none() {
        crate::ingest::publish(dir, CONTRIBUTION_LIMIT_FILE, &limit)?;
    }
    Ok(limit)
}

pub struct TrafficEngine {
    ingest: DurabilityPipeline,
    archive: Archive,
    // A failed commit or projection requires reopening from the durable prefix.
    projection: Option<Projection>,
    _writer: File,
}

impl TrafficEngine {
    #[cfg(all(feature = "storage-v2", feature = "storage-v2-test-support"))]
    #[doc(hidden)]
    pub fn pause_sync_for_test(
        &mut self,
        reached: std::sync::mpsc::Sender<(u64, u64)>,
        proceed: std::sync::mpsc::Receiver<()>,
    ) {
        self.ingest.pause_sync_for_test(reached, proceed);
    }

    /// Open a dedicated, existing directory with exclusive writer access.
    ///
    /// # Errors
    ///
    /// Returns an error if the committed journal cannot be opened or projected.
    pub fn open(dir: &Path) -> io::Result<Self> {
        Self::open_with_contribution_limit(dir, std::env::var(CONTRIBUTION_LIMIT_ENV))
    }

    fn open_with_contribution_limit(
        dir: &Path,
        configured: Result<String, std::env::VarError>,
    ) -> io::Result<Self> {
        let writer = crate::manifest::lock_writer(dir)?;
        let mut ingest = DurabilityPipeline::open(dir, FIRST_SEQ)?;
        let (archive, snapshot) = Archive::open(dir)?;
        let state = if let Some(snapshot) = &snapshot {
            snapshot.entries_for_query()?;
            snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?
        } else {
            ArchiveState {
                layout: TierLayout::default(),
                through: None,
                contribution_limit: None,
            }
        };
        if state.through > ingest.acknowledged_through() {
            return Err(invalid("archive checkpoint is ahead of the journal"));
        }
        let limit = contribution_limit(dir, configured, state.contribution_limit)?;
        // A legacy archive was projected with unlimited history. Rebuild its
        // buckets under the same policy used by future maintenance and reopen.
        let archive_through = state.through.filter(|_| state.contribution_limit.is_some());
        let checkpoint = snapshot.as_ref().and_then(Snapshot::checkpoint);
        let mut projection = if let Some(generation) = checkpoint {
            if state.through < ingest.base_through() {
                return Err(invalid(
                    "projection checkpoint does not cover the journal base",
                ));
            }
            let mut projection = Projection::restore(&ingest, generation, state, limit)?;
            let archive_read = ArchiveRead {
                archive: &archive,
                snapshot: OnceCell::new(),
            };
            let mut reader = ingest.committed_records()?;
            while let Some(record) = reader.read_next()? {
                if Some(record.seq) > state.through {
                    projection.apply(
                        &ingest,
                        serde_json::from_slice(&record.payload)?,
                        record.ts_ms,
                        Some(&archive_read),
                    )?;
                }
            }
            projection
        } else {
            if ingest.base_through().is_some() {
                return Err(invalid("missing projection checkpoint for journal base"));
            }
            let mut projection = Self::replay(&ingest, state.layout, archive_through, limit)?;
            if !projection.traffic.dirty_archive.is_empty() {
                Self::publish_replay(&archive, &ingest, &mut projection)?;
            }
            projection.traffic.unload_archive();
            projection
        };
        drop(snapshot);
        // Prune legacy zero-traffic ghosts only after the whole journal tail has
        // been replayed, so Evidence events can still resolve their session.
        let pruned = projection.prune_zero_traffic_ghosts();
        if pruned > 0 {
            tracing::info!(pruned, "pruned zero-traffic ghost sessions");
        }
        if ingest.needs_rotation() {
            // A crash can leave the checkpoint published before the segment seal.
            if checkpoint.is_none() || state.through != ingest.acknowledged_through() {
                Self::publish_checkpoint(&archive, &ingest, &projection, state.layout)?;
            }
            projection.traffic.unload_archive();
            Self::rotate(&archive, &mut ingest, &projection)?;
        }
        Self::reclaim(&archive, &ingest)?;
        Ok(Self {
            ingest,
            archive,
            projection: Some(projection),
            _writer: writer,
        })
    }

    fn replay(
        ingest: &DurabilityPipeline,
        layout: TierLayout,
        archive_through: Option<u64>,
        contribution_limit: NonZeroUsize,
    ) -> io::Result<Projection> {
        let mut projection = Projection {
            traffic: TrafficProjection {
                layout,
                contribution_limit,
                ..TrafficProjection::default()
            },
            ..Projection::default()
        };
        let mut reader = ingest.committed_records()?;
        while let Some(record) = reader.read_next()? {
            let event = serde_json::from_slice(&record.payload)?;
            projection.apply(ingest, event, record.ts_ms, None)?;
            if archive_through == Some(record.seq) {
                projection.traffic.dirty_archive.clear();
            }
        }
        Ok(projection)
    }

    fn publish_replay(
        archive: &Archive,
        ingest: &DurabilityPipeline,
        projection: &mut Projection,
    ) -> io::Result<()> {
        let traffic = &mut projection.traffic;
        archive.publish(
            ArchiveState {
                layout: traffic.layout,
                through: ingest.acknowledged_through(),
                contribution_limit: Some(traffic.contribution_limit),
            },
            traffic
                .aggregate
                .facts(traffic.layout.archived())
                .map(|fact| fact.map_err(aggregate_error)),
            &traffic.dirty_archive,
        )?;
        traffic.dirty_archive.clear();
        Ok(())
    }

    fn publish_checkpoint(
        archive: &Archive,
        ingest: &DurabilityPipeline,
        projection: &Projection,
        layout: TierLayout,
    ) -> io::Result<()> {
        let traffic = &projection.traffic;
        let state = traffic.archive_state(layout, ingest.acknowledged_through());
        archive.publish_incremental(
            state,
            &traffic.aggregate,
            &traffic.dirty_archive,
            |generation| projection.save(ingest, generation, state),
        )
    }

    fn rotate(
        archive: &Archive,
        ingest: &mut DurabilityPipeline,
        projection: &Projection,
    ) -> io::Result<()> {
        let mut referenced = HashSet::new();
        let mut mark_fact = |fact: &TrafficFact| {
            referenced.insert((Domain, fact.domain_id.0));
            referenced.insert((RemoteIp, fact.remote_ip_id.0));
        };
        for fact in projection.traffic.aggregate.facts(TimeWindow {
            from_ms: projection.traffic.layout.minute_from(),
            to_ms: i64::MAX,
        }) {
            mark_fact(&fact.map_err(aggregate_error)?);
        }
        archive.visit_facts(mark_fact)?;
        for session in projection.sessions.values() {
            if let Some(policy) = session.fact.policy_flow {
                referenced.insert((PolicyFlow, policy.flow_id.0));
            }
            referenced.insert((Domain, session.fact.domain_id.0));
            if let Some(id) =
                ingest.dictionary_id(RemoteIp, &session.fact.key.remote_ip.to_string())
            {
                referenced.insert((RemoteIp, id));
            }
            for (_, _, fact) in &session.contributions {
                referenced.insert((Domain, fact.domain_id.0));
                referenced.insert((RemoteIp, fact.remote_ip_id.0));
            }
        }
        let mut rotated = false;
        crate::manifest::with_unpinned_generations(archive.directory(), |_| {
            ingest.rotate(|kind, id| {
                !matches!(kind, PolicyFlow | Domain | RemoteIp) || referenced.contains(&(kind, id))
            })?;
            rotated = true;
            Ok(())
        })?;
        if !rotated {
            ingest.rotate(|_, _| true)?;
        }
        Ok(())
    }

    fn reclaim(archive: &Archive, ingest: &DurabilityPipeline) -> io::Result<()> {
        archive.reclaim()?;
        crate::manifest::with_unpinned_generations(archive.directory(), |manifest| {
            let generation = manifest.as_ref().and_then(|manifest| manifest.checkpoint);
            let through = manifest.and_then(|manifest| {
                manifest.checkpoint?;
                manifest.archive?.through
            });
            ingest.reclaim_segments(through)?;
            for entry in fs::read_dir(ingest.directory())? {
                let entry = entry?;
                let name = entry.file_name();
                let candidate = name
                    .to_str()
                    .and_then(|name| name.strip_prefix("projection-"))
                    .and_then(|name| {
                        name.strip_suffix(".json.zst")
                            .or_else(|| name.strip_suffix(".json"))
                    })
                    .and_then(|name| name.parse::<u64>().ok());
                if candidate.is_some() && candidate != generation {
                    fs::remove_file(entry.path())?;
                }
            }
            File::open(ingest.directory())?.sync_all()
        })
    }

    /// Append and synchronize a batch before projecting it into hot storage.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid telemetry, admission, durability, or projection failure.
    pub fn append_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
    ) -> io::Result<PersistDisposition> {
        self.append_batch_with_sequence_base(batch, attributions, received_at_ms, false)
    }

    /// Append a Collector batch whose wire sequence starts at one.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid telemetry, admission, durability, or projection failure.
    pub fn append_agent_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
    ) -> io::Result<PersistDisposition> {
        if batch.sequence == 0 {
            return Err(invalid("Agent sequence must start at one"));
        }
        self.append_batch_with_sequence_base(batch, attributions, received_at_ms, true)
    }

    fn append_batch_with_sequence_base(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at_ms: u64,
        one_based: bool,
    ) -> io::Result<PersistDisposition> {
        self.projection()?;
        if batch.gateway_id.is_empty() || batch.boot_id.is_empty() {
            return Err(invalid("gateway and boot IDs must be nonempty"));
        }
        let identity = BatchIdentity {
            gateway_id: batch.gateway_id.clone(),
            boot_id: batch.boot_id.clone(),
            sequence: batch.sequence,
            one_based,
        };
        if self
            .ingest
            .check_batch(&identity)
            .map_err(io::Error::other)?
            == AcceptOutcome::Duplicate
        {
            return Ok(PersistDisposition::Duplicate);
        }

        let default = FlowAttribution::default();
        let flows: Vec<_> = batch
            .flows
            .iter()
            .enumerate()
            .map(|(index, flow)| Flow::new(flow, attributions.get(index).unwrap_or(&default)))
            .collect::<io::Result<_>>()?;
        self.validate_batch(&batch.gateway_id, &flows, batch.sent_at, received_at_ms)?;
        let devices = batch
            .device_observations
            .iter()
            .filter_map(|device| device_value(&batch.gateway_id, &device.mac))
            .collect();
        let event = Event::Batch {
            gateway: batch.gateway_id.clone(),
            boot: batch.boot_id.clone(),
            sent_at_ms: batch.sent_at,
            devices,
            flows,
        };
        self.commit(&identity, event, received_at_ms)?;
        Ok(PersistDisposition::Accepted)
    }

    /// Journal newly observed evidence for an exact session lifetime.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid input, durability, or projection failure.
    pub fn reclassify_flow(
        &mut self,
        gateway: &str,
        flow: &FlowDelta,
        attribution: &FlowAttribution,
        observed_at_ms: u64,
    ) -> io::Result<()> {
        let flow = Flow::new(flow, attribution)?;
        let projection = self.projection()?;
        let Some(key) = projection.evidence_target(&self.ingest, gateway, &flow)? else {
            return Ok(());
        };
        let mut merged = projection.sessions[&key].attribution.clone();
        if !merged.merge(attribution) {
            return Ok(());
        }
        let identity = BatchIdentity {
            // External batches cannot use this namespace.
            gateway_id: String::new(),
            boot_id: "evidence".to_owned(),
            sequence: projection.evidence_count,
            one_based: false,
        };
        self.commit(
            &identity,
            Event::Evidence {
                gateway: gateway.to_owned(),
                flow: Box::new(flow),
            },
            observed_at_ms,
        )
    }

    /// Read the half-open window, preserving each fact's actual bucket width.
    /// Use [`Self::query_routed`] to inspect tier boundaries or require finer data.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or an archive bucket would be
    /// partially included.
    pub fn query_window(&self, window: TimeWindow) -> io::Result<Vec<TrafficFact>> {
        Ok(self
            .query_routed(window, Tier::Day)?
            .into_iter()
            .flat_map(|slice| slice.facts)
            .collect())
    }

    /// Identify the hot projection and sealed archive used by traffic queries.
    ///
    /// # Errors
    /// Returns an error if the projection or archive is unavailable.
    pub fn query_generation(&self) -> io::Result<(Option<u64>, Option<u64>)> {
        self.projection()?;
        Ok((
            self.ingest.acknowledged_through(),
            crate::manifest::current_generation(self.archive.directory())?,
        ))
    }

    // The immutable backend borrow spans both planning and execution. A writer
    // cannot publish or project a newer sequence during this read.
    pub(crate) fn query_state(&self) -> io::Result<(&Path, ArchiveState, &HotAggregator)> {
        let traffic = &self.projection()?.traffic;
        Ok((
            self.archive.directory(),
            ArchiveState {
                layout: traffic.layout,
                through: self.ingest.acknowledged_through(),
                contribution_limit: Some(traffic.contribution_limit),
            },
            &traffic.aggregate,
        ))
    }

    pub(crate) fn dirty_archive(&self) -> io::Result<&BTreeSet<i64>> {
        Ok(&self.projection()?.traffic.dirty_archive)
    }

    /// Read exclusive, chronological tier slices up to the requested bucket width.
    /// Day and hour slices require whole buckets. Minute slices select by bucket
    /// start, preserving the hot query contract. Expired time is omitted.
    ///
    /// # Errors
    ///
    /// Returns an error if the available tier is too coarse, an archive bucket
    /// would be partially included, or the archive or journal cannot be read.
    pub fn query_routed(
        &self,
        window: TimeWindow,
        max_bucket: Tier,
    ) -> io::Result<Vec<RoutedTraffic>> {
        let traffic = &self.projection()?.traffic;
        let mut slices = Vec::new();
        let mut snapshot = None;
        for tier in [Tier::Day, Tier::Hour, Tier::Minute] {
            let Some(window) = traffic.layout.clip(tier, window) else {
                continue;
            };
            let width = i64::from(tier.bucket_ms());
            if tier > max_bucket {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "window {window:?} has {tier:?} data, requested at most {max_bucket:?}"
                    ),
                ));
            }
            if tier != Tier::Minute && (window.from_ms % width != 0 || window.to_ms % width != 0) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("window {window:?} must align to whole {tier:?} buckets"),
                ));
            }
            let facts = if tier == Tier::Minute {
                traffic
                    .aggregate
                    .facts(window)
                    .map(|fact| fact.map_err(aggregate_error))
                    .collect::<io::Result<_>>()?
            } else {
                let snapshot = match &snapshot {
                    Some(snapshot) => snapshot,
                    None => snapshot.insert(
                        self.archive
                            .snapshot()?
                            .ok_or_else(|| invalid("archive manifest is missing"))?,
                    ),
                };
                let mut facts = self.archive.query(snapshot, tier, window)?;
                if traffic
                    .dirty_archive
                    .range(window.from_ms..window.to_ms)
                    .next()
                    .is_some()
                {
                    facts.retain(|fact| !traffic.dirty_archive.contains(&fact.bucket_start_ms));
                    for fact in traffic.aggregate.facts(window) {
                        facts.push(fact.map_err(aggregate_error)?);
                    }
                    facts.sort_by_key(|fact| fact.bucket_start_ms);
                }
                facts
            };
            slices.push(RoutedTraffic {
                tier,
                window,
                facts,
            });
        }
        Ok(slices)
    }

    /// Advance traffic retention cutoffs and publish a single new snapshot.
    /// Late writes and evidence use the published cutoffs. Retention cutoffs
    /// advance monotonically, including when the configured ages increase.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid ages, archive publication, or reclamation.
    pub fn maintain_traffic(&mut self, now_ms: u64, policy: TrafficRetention) -> io::Result<()> {
        self.maintain_retention(now_ms, policy, 0)
    }

    pub fn maintain_retention(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
    ) -> io::Result<()> {
        let current = self.projection()?.traffic.layout;
        let layout = current.advance(now_ms, policy)?;
        let mut projection = self.projection.take().expect("validated projection");
        let evicted = projection.evict_sessions(now_ms, flow_sessions_days);
        let rotate = self.ingest.needs_rotation() || evicted;
        if rotate || layout != current {
            if current.day_from() != layout.day_from() {
                for session in projection.sessions.values_mut() {
                    session
                        .contributions
                        .retain(|(_, event_at, _)| *event_at >= layout.day_from());
                }
            }
            Self::publish_checkpoint(&self.archive, &self.ingest, &projection, layout)?;
            projection.traffic.layout = layout;
            projection.traffic.unload_archive();
            if rotate {
                Self::rotate(&self.archive, &mut self.ingest, &projection)?;
            }
        }
        self.projection = Some(projection);
        Self::reclaim(&self.archive, &self.ingest)
    }

    /// Merge a bounded pair of contiguous sealed parts in one tier.
    /// Returns false when no eligible pair exists.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` when the current generation is pinned, or an
    /// error if the archive cannot be read, published, or reclaimed.
    pub fn compact_archive(&mut self) -> io::Result<bool> {
        self.projection()?;
        self.archive.compact()
    }

    /// Read cumulative snapshots of traffic-bearing sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn sessions(&self) -> io::Result<impl Iterator<Item = &FlowSessionFact>> {
        Ok(self
            .projection()?
            .sessions
            .values()
            .map(|s| &s.fact)
            .filter(|fact| has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets)))
    }

    /// Read cumulative snapshots and attribution details of traffic-bearing sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn session_records(&self) -> io::Result<impl Iterator<Item = FlowSessionRecord<'_>>> {
        Ok(self
            .projection()?
            .sessions
            .values()
            .filter(|session| session.has_traffic())
            .map(Session::record))
    }

    /// Scan traffic-bearing sessions, charging all examined rows before filtering.
    ///
    /// # Errors
    /// Returns an error if recovery is required or the session query exceeds its limits.
    pub fn bounded_session_records<'a>(
        &'a self,
        budget: &'a SessionScanBudget,
    ) -> Result<impl Iterator<Item = Result<FlowSessionRecord<'a>, QueryError>>, QueryError> {
        let sessions = &self.projection()?.sessions;
        budget.check_rows(sessions.len())?;
        Ok(sessions
            .values()
            .scan(false, move |failed, session| {
                if *failed {
                    return None;
                }
                let record = session.record();
                let charged = budget.charge(record);
                *failed = charged.is_err();
                Some(charged.map(|()| session.has_traffic().then_some(record)))
            })
            .filter_map(Result::transpose))
    }

    /// Walk traffic-bearing sessions in cursor order, charging only visited rows.
    ///
    /// # Errors
    /// Returns an error if recovery is required or the query exceeds its limits.
    pub fn last_seen_session_records<'a>(
        &'a self,
        budget: &'a SessionScanBudget,
        cursor: Option<(i64, &str)>,
        descending: bool,
        window: Option<(u64, u64)>,
    ) -> Result<
        impl Iterator<Item = Result<(&'a str, FlowSessionRecord<'a>), QueryError>>,
        QueryError,
    > {
        let projection = self.projection()?;
        let index = &projection.sessions_by_last_seen;
        // Query windows have exclusive upper bounds at or below i64::MAX.
        let (from, to) = window.map_or((i64::MIN, None), |(from, to)| {
            (last_seen_sort_value(from), Some(last_seen_sort_value(to)))
        });
        let lower = Included((from, None));
        let upper = to.map_or(Unbounded, |time| Excluded((time, None)));
        let cursor_in_window = |time| time >= from && to.is_none_or(|to| time < to);
        let entries: Box<dyn Iterator<Item = (&LastSeenKey, &FlowSessionKey)> + 'a> =
            if cursor.is_some_and(|(time, _)| {
                if descending {
                    time < from
                } else {
                    to.is_some_and(|to| time >= to)
                }
            }) || to.is_some_and(|to| from >= to)
            {
                Box::new(std::iter::empty())
            } else if descending {
                // Descending pages reverse timestamps, but IDs in each timestamp
                // still run forward. Seek directly to each preceding group.
                let mut cursor = cursor
                    .filter(|(time, _)| cursor_in_window(*time))
                    .map(|(time, id)| (time, Some(Arc::from(id))));
                let mut group_end = cursor
                    .as_ref()
                    .map_or(upper, |(time, _)| Excluded((*time, None)));
                Box::new(
                    std::iter::from_fn(move || {
                        if let Some((time, id)) = cursor.take() {
                            return Some(
                                index.range((
                                    Excluded((time, id)),
                                    time.checked_add(1)
                                        .map_or(Unbounded, |next| Excluded((next, None))),
                                )),
                            );
                        }
                        if group_end == Excluded((from, None)) {
                            return None;
                        }
                        let (&(time, _), _) = index
                            .range((lower.clone(), group_end.clone()))
                            .next_back()?;
                        let end = std::mem::replace(&mut group_end, Excluded((time, None)));
                        Some(index.range((Included((time, None)), end)))
                    })
                    .flatten(),
                )
            } else {
                let start = cursor
                    .filter(|(time, _)| cursor_in_window(*time))
                    .map_or(lower, |(time, id)| Excluded((time, Some(Arc::from(id)))));
                Box::new(index.range((start, upper)))
            };
        Ok(entries
            .enumerate()
            .scan(false, move |failed, (offset, ((_, id), key))| {
                if *failed {
                    return None;
                }
                let record = projection.sessions[key].record();
                let result = budget
                    .check_rows(offset + 1)
                    .and_then(|()| budget.charge(record));
                *failed = result.is_err();
                Some(result.map(|()| (id.as_deref().expect("indexed session ID"), record)))
            }))
    }

    /// Look up the durable V2 device ID for a gateway and six-byte MAC address.
    #[must_use]
    pub fn device_id(&self, gateway: &str, mac: &[u8]) -> Option<DeviceId> {
        device_value(gateway, mac)
            .and_then(|value| self.ingest.dictionary_id(Device, &value))
            .map(DeviceId)
    }

    /// Count each session once when its observed span overlaps the window.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn unique_session_count(&self, window: TimeWindow) -> io::Result<u64> {
        count_sessions(
            window,
            self.projection()?.sessions.values().map(|s| &s.fact),
        )
        .map_err(io::Error::other)
    }

    /// Count observed gateway/MAC pairs.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn device_count(&self) -> io::Result<usize> {
        Ok(self.projection()?.devices.len())
    }

    /// Resolve a durable fact reference. ID zero represents an absent value.
    #[must_use]
    pub fn resolve(&self, kind: DictionaryKind, id: u64) -> Option<&str> {
        self.ingest.resolve(kind, id)
    }

    /// Look up the durable dictionary ID for an exact value.
    #[must_use]
    pub fn dictionary_id(&self, kind: DictionaryKind, value: &str) -> Option<u64> {
        self.ingest.dictionary_id(kind, value)
    }

    /// Return the latest traffic-bearing `last_seen_at_ms` per identified device.
    /// When `window` is given, only sessions whose `last_seen_at_ms` falls in
    /// `[from_ms, to_ms)` are included.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or a timestamp overflows `i64`.
    pub fn device_last_traffic_seen(
        &self,
        window: Option<TimeWindow>,
    ) -> io::Result<HashMap<DeviceId, i64>> {
        let projection = self.projection()?;
        let mut by_device = HashMap::new();
        match window {
            None => {
                for (&device_id, &ts) in &projection.device_last_traffic_seen {
                    if device_id != DeviceId::UNIDENTIFIED {
                        by_device.insert(device_id, i64::try_from(ts).map_err(invalid)?);
                    }
                }
            }
            Some(window) => {
                if window.from_ms >= window.to_ms {
                    return Ok(by_device);
                }
                for session in projection.sessions.values() {
                    let fact = &session.fact;
                    if fact.device_id == DeviceId::UNIDENTIFIED
                        || !has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets)
                    {
                        continue;
                    }
                    let ts = i64::try_from(fact.last_seen_at_ms).map_err(invalid)?;
                    if (window.from_ms..window.to_ms).contains(&ts) {
                        let entry = by_device.entry(fact.device_id).or_insert(ts);
                        *entry = (*entry).max(ts);
                    }
                }
            }
        }
        Ok(by_device)
    }

    /// Return the organization of the latest traffic-bearing session with known
    /// attribution for each known application. Break timestamp ties by the
    /// lexicographically greatest organization name.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn application_organizations(&self) -> io::Result<HashMap<ApplicationId, OrganizationId>> {
        self.application_organizations_with(|_| Ok(()))
    }

    /// Aggregate application organizations while visiting the same traffic-bearing
    /// sessions for additional query-side statistics.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or the visitor returns an error.
    pub fn application_organizations_with<E: From<io::Error>>(
        &self,
        mut visit: impl FnMut(&FlowSessionFact) -> Result<(), E>,
    ) -> Result<HashMap<ApplicationId, OrganizationId>, E> {
        let mut latest = HashMap::new();
        for fact in self.sessions()? {
            visit(fact)?;
            if matches!(
                self.resolve(Application, fact.application_id.0),
                None | Some("" | "unknown")
            ) {
                continue;
            }
            let Some(organization) = self.resolve(Organization, fact.organization_id.0) else {
                continue;
            };
            if matches!(organization, "" | "unknown") {
                continue;
            }
            let candidate = (fact.last_seen_at_ms, organization);
            let best = latest
                .entry(fact.application_id)
                .or_insert((candidate, fact.organization_id));
            if candidate > best.0 {
                *best = (candidate, fact.organization_id);
            }
        }
        Ok(latest
            .into_iter()
            .map(|(app, (_, organization))| (app, organization))
            .collect())
    }

    /// Aggregate unique traffic-bearing session counts, exact `last_seen_at_ms`,
    /// and distinct identified clients by organization.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or a timestamp overflows `i64`.
    pub fn organization_session_stats(
        &self,
    ) -> io::Result<HashMap<OrganizationId, FlowGroupSessionStats>> {
        let unknown = OrganizationId(
            self.ingest
                .dictionary_id(Organization, "unknown")
                .unwrap_or(0),
        );
        self.flow_group_session_stats(|fact| {
            if fact.organization_id.0 == 0 && unknown.0 != 0 {
                unknown
            } else {
                fact.organization_id
            }
        })
    }

    /// Aggregate unique traffic-bearing session counts and exact `last_seen_at_ms`
    /// by protocol.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or a timestamp overflows `i64`.
    pub fn protocol_session_stats(&self) -> io::Result<HashMap<ProtocolId, FlowGroupSessionStats>> {
        let unknown = ProtocolId(self.ingest.dictionary_id(Protocol, "unknown").unwrap_or(0));
        self.flow_group_session_stats(|fact| {
            if fact.protocol_id.0 == 0 && unknown.0 != 0 {
                unknown
            } else {
                fact.protocol_id
            }
        })
    }

    fn flow_group_session_stats<K: Eq + std::hash::Hash>(
        &self,
        key_fn: impl Fn(&FlowSessionFact) -> K,
    ) -> io::Result<HashMap<K, FlowGroupSessionStats>> {
        let projection = self.projection()?;
        let mut grouped: HashMap<K, (u64, Option<i64>, HashSet<DeviceId>)> = HashMap::new();
        for session in projection.sessions.values() {
            let fact = &session.fact;
            if !has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets) {
                continue;
            }
            let ts = i64::try_from(fact.last_seen_at_ms).map_err(invalid)?;
            let entry = grouped
                .entry(key_fn(fact))
                .or_insert((0, None, HashSet::new()));
            entry.0 += 1;
            entry.1 = Some(entry.1.map_or(ts, |prev| prev.max(ts)));
            if fact.device_id != DeviceId::UNIDENTIFIED {
                entry.2.insert(fact.device_id);
            }
        }
        Ok(grouped
            .into_iter()
            .map(|(key, (flows, last_seen_ms, clients))| {
                (
                    key,
                    FlowGroupSessionStats {
                        flows,
                        last_seen_ms,
                        clients: clients.len() as u64,
                    },
                )
            })
            .collect())
    }

    /// Return all-history representative domain, representative application, and
    /// deduplicated client count for each requested destination IP.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn destination_metadata(
        &self,
        ips: &[IpAddr],
    ) -> io::Result<HashMap<IpAddr, DestinationMetadata>> {
        let projection = self.projection()?;
        let mut result = HashMap::with_capacity(ips.len());
        for &ip in ips {
            if result.contains_key(&ip) {
                continue;
            }
            let Some(keys) = projection.sessions_by_remote_ip.get(&ip) else {
                result.insert(ip, DestinationMetadata::default());
                continue;
            };
            let mut clients = HashSet::new();
            let mut best_domain: Option<(u64, &str)> = None;
            let mut best_app: Option<(u64, &str)> = None;
            for key in keys {
                let fact = &projection.sessions[key].fact;
                if !has_traffic(fact.upload_bytes, fact.download_bytes, fact.packets) {
                    continue;
                }
                if fact.device_id != DeviceId::UNIDENTIFIED {
                    clients.insert(fact.device_id);
                }
                if fact.domain_id.0 != 0
                    && let Some(domain) = self.ingest.resolve(Domain, fact.domain_id.0)
                {
                    let candidate = (fact.last_seen_at_ms, domain);
                    if best_domain.is_none_or(|current| candidate > current) {
                        best_domain = Some(candidate);
                    }
                }
                if fact.application_id.0 != 0
                    && let Some(app) = self.ingest.resolve(Application, fact.application_id.0)
                    && !app.is_empty()
                    && app != "unknown"
                {
                    let candidate = (fact.last_seen_at_ms, app);
                    if best_app.is_none_or(|current| candidate > current) {
                        best_app = Some(candidate);
                    }
                }
            }
            result.insert(
                ip,
                DestinationMetadata {
                    domain: best_domain.map(|(_, domain)| domain.to_owned()),
                    client_count: clients.len() as u64,
                    application: best_app.map(|(_, app)| app.to_owned()),
                },
            );
        }
        Ok(result)
    }

    /// Resolve the device key to the gateway and MAC used by collector metadata.
    #[must_use]
    pub fn device_identity(&self, id: DeviceId) -> Option<(&str, [u8; 6])> {
        let (gateway, mac) = self.resolve(Device, id.0)?.rsplit_once(':')?;
        let mut values = mac.strip_prefix('[')?.strip_suffix(']')?.split(", ");
        let mut bytes = [0; 6];
        for byte in &mut bytes {
            *byte = u8::from_str_radix(values.next()?, 16).ok()?;
        }
        values.next().is_none().then_some((gateway, bytes))
    }

    /// Check that previous appends reached the durability boundary.
    /// Each append synchronizes before returning, so there is no pending data.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn flush(&self) -> io::Result<()> {
        self.projection().map(|_| ())
    }

    fn projection(&self) -> io::Result<&Projection> {
        self.projection
            .as_ref()
            .ok_or_else(|| io::Error::other("V2 backend requires reopening"))
    }

    fn validate_batch(
        &self,
        gateway: &str,
        flows: &[Flow],
        sent_at_ms: u64,
        received_at_ms: u64,
    ) -> io::Result<()> {
        let projection = self.projection()?;
        let existing = &projection.sessions;
        let gateway_id = GatewayId(self.ingest.dictionary_id(Gateway, gateway).unwrap_or(0));
        let mut totals = HashMap::new();
        for flow in flows {
            let event_at_ms = flow.event_at_ms(sent_at_ms)?;
            projection.traffic.layout.bucket(event_at_ms)?;
            let key = flow.key(gateway_id, received_at_ms)?;
            let counts = totals.entry(key).or_insert_with(|| {
                existing
                    .get(&key)
                    .map_or([0; 3], |session| session.traffic())
            });
            add_traffic(counts, flow.traffic())?;
        }
        Ok(())
    }

    fn commit(&mut self, identity: &BatchIdentity, event: Event, ts: u64) -> io::Result<()> {
        let ts_ms = i64::try_from(ts).map_err(invalid)?;
        let seq = self
            .ingest
            .acknowledged_through()
            .map_or(Some(FIRST_SEQ), |seq| seq.checked_add(1))
            .ok_or_else(|| io::Error::other("journal sequence exhausted"))?;
        // The event supplies the source of truth. IDs are staged here and
        // published by ingest only after the journal and batch metadata sync.
        let refs = self.ingest.prepare_refs(event.dictionary_values())?;
        let record = JournalRecord {
            seq,
            ts_ms,
            payload: serde_json::to_vec(&event)?,
        };
        let mut projection = self
            .projection
            .take()
            .ok_or_else(|| io::Error::other("V2 backend requires reopening"))?;
        let outcome = self
            .ingest
            .accept_batch(identity, &[record], &refs)
            .map_err(io::Error::other)?;
        if outcome != AcceptOutcome::Accepted {
            return Err(io::Error::other("unexpected duplicate after V2 admission"));
        }
        let archive_read = ArchiveRead {
            archive: &self.archive,
            snapshot: OnceCell::new(),
        };
        projection.apply(&self.ingest, event, ts_ms, Some(&archive_read))?;
        drop(archive_read);
        let rotate = self.ingest.needs_rotation();
        if rotate {
            Self::publish_checkpoint(
                &self.archive,
                &self.ingest,
                &projection,
                projection.traffic.layout,
            )?;
            projection.traffic.unload_archive();
            Self::rotate(&self.archive, &mut self.ingest, &projection)?;
        }
        self.projection = Some(projection);
        if rotate {
            Self::reclaim(&self.archive, &self.ingest)?;
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
enum Event {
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
    fn dictionary_values(&self) -> HashSet<(DictionaryKind, String)> {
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
            if let Some(domain) = &attr.domain {
                values.insert((Domain, domain.clone()));
            }
        }
        values
    }
}

#[derive(Deserialize, Serialize)]
struct Flow {
    protocol: u8,
    client_ip: IpAddr,
    client_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
    direction: i32,
    scope: i32,
    lifecycle: i32,
    started_at_ms: u64,
    last_seen_at_ms: u64,
    mac: Vec<u8>,
    policy_flow_id: String,
    upload_bytes: u64,
    download_bytes: u64,
    packets: u64,
    attribution: FlowAttribution,
    #[serde(default)]
    path_type: i32,
    #[serde(default)]
    nat: i32,
    #[serde(default)]
    source_segment: String,
    #[serde(default)]
    destination_segment: String,
}

impl Flow {
    fn new(flow: &FlowDelta, attribution: &FlowAttribution) -> io::Result<Self> {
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
            attribution: attribution.clone(),
            path_type: flow.path_type,
            nat: flow.nat,
            source_segment: flow.source_segment.clone(),
            destination_segment: flow.destination_segment.clone(),
        })
    }

    fn key(&self, gateway_id: GatewayId, received_at_ms: u64) -> io::Result<FlowSessionKey> {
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

    fn event_at_ms(&self, sent_at_ms: u64) -> io::Result<i64> {
        i64::try_from(nonzero_or(self.last_seen_at_ms, sent_at_ms)).map_err(invalid)
    }

    fn traffic(&self) -> [u64; 3] {
        [self.upload_bytes, self.download_bytes, self.packets]
    }
}

/// Format the stable session identifier used by flow responses and cursors.
pub fn session_id_string(key: &FlowSessionKey, gateway: &str) -> String {
    fn octets(ip: IpAddr, buffer: &mut [u8; 16]) -> &[u8] {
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

type LastSeenKey = (i64, Option<Arc<str>>);

fn last_seen_sort_value(last_seen: u64) -> i64 {
    i64::try_from(last_seen).unwrap_or(i64::MAX)
}

/// Identity of an un-ended session's agent policy flow. Lifecycle events may
/// carry a fresh `first_seen_unix_ms`, so this index is used before falling
/// back to a legacy tuple match.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct PolicyLifecycleKey {
    gateway_id: GatewayId,
    boot_id: BootId,
    flow_id: PolicyFlowId,
    direction: Direction,
}

struct Projection {
    traffic: TrafficProjection,
    devices: HashSet<DeviceId>,
    sessions: HashMap<FlowSessionKey, Session>,
    sessions_by_last_seen: BTreeMap<LastSeenKey, FlowSessionKey>,
    device_last_traffic_seen: HashMap<DeviceId, u64>,
    sessions_by_remote_ip: HashMap<IpAddr, Vec<FlowSessionKey>>,
    /// Only un-ended sessions with a policy flow. Maintained on insertion,
    /// end, eviction, and rebuild; never read via an O(N) session scan.
    sessions_by_policy_flow: HashMap<PolicyLifecycleKey, FlowSessionKey>,
    evidence_count: u64,
    /// Legacy zero-traffic lifecycle events that matched zero or several
    /// candidates and were dropped rather than guessing a session.
    ambiguous_legacy_lifecycle_dropped: u64,
    /// Hard cap, overridable in tests.
    max_sessions: usize,
    /// Stale-open grace, overridable in tests.
    stale_open_grace_ms: u64,
}

impl Default for Projection {
    fn default() -> Self {
        Self {
            traffic: TrafficProjection::default(),
            devices: HashSet::new(),
            sessions: HashMap::new(),
            sessions_by_last_seen: BTreeMap::new(),
            device_last_traffic_seen: HashMap::new(),
            sessions_by_remote_ip: HashMap::new(),
            sessions_by_policy_flow: HashMap::new(),
            evidence_count: 0,
            ambiguous_legacy_lifecycle_dropped: 0,
            max_sessions: MAX_SESSIONS,
            stale_open_grace_ms: STALE_OPEN_GRACE_MS,
        }
    }
}

struct TrafficProjection {
    layout: TierLayout,
    aggregate: HotAggregator,
    // Complete replacement buckets, rebuilt from the journal tail on reopen.
    dirty_archive: BTreeSet<i64>,
    next_correction_id: u64,
    contribution_limit: NonZeroUsize,
}

impl Default for TrafficProjection {
    fn default() -> Self {
        Self {
            layout: TierLayout::default(),
            aggregate: HotAggregator::default(),
            dirty_archive: BTreeSet::new(),
            next_correction_id: 0,
            contribution_limit: NonZeroUsize::new(DEFAULT_CONTRIBUTION_LIMIT).unwrap(),
        }
    }
}

struct ArchiveRead<'a> {
    archive: &'a Archive,
    snapshot: OnceCell<Snapshot>,
}

impl ArchiveRead<'_> {
    fn snapshot(&self) -> io::Result<&Snapshot> {
        if let Some(snapshot) = self.snapshot.get() {
            return Ok(snapshot);
        }
        let snapshot = self
            .archive
            .snapshot()?
            .ok_or_else(|| invalid("archive manifest is missing"))?;
        Ok(self.snapshot.get_or_init(|| snapshot))
    }
}

impl TrafficProjection {
    fn archive_state(&self, layout: TierLayout, through: Option<u64>) -> ArchiveState {
        ArchiveState {
            layout,
            through,
            contribution_limit: Some(self.contribution_limit),
        }
    }

    fn unload_archive(&mut self) {
        self.aggregate.unload_before(self.layout.minute_from());
        self.dirty_archive.clear();
    }

    fn prepare_archive_bucket(
        &mut self,
        archive: Option<&ArchiveRead<'_>>,
        tier: Tier,
        start: i64,
    ) -> io::Result<()> {
        if tier == Tier::Minute || self.dirty_archive.contains(&start) {
            return Ok(());
        }
        if let Some(archive) = archive {
            let window = TimeWindow {
                from_ms: start,
                to_ms: start + i64::from(tier.bucket_ms()),
            };
            for fact in archive.archive.query(archive.snapshot()?, tier, window)? {
                self.aggregate.apply_fact(&fact).map_err(aggregate_error)?;
            }
        }
        self.dirty_archive.insert(start);
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
struct Session {
    #[serde(skip)]
    cursor_id: Option<Arc<str>>,
    fact: FlowSessionFact,
    attribution: FlowAttribution,
    path_type: i32,
    nat: i32,
    source_segment: String,
    destination_segment: String,
    contributions: VecDeque<(u64, i64, TrafficFact)>,
    traffic_event_count: u64,
    dropped_contributions: u64,
}

impl Projection {
    fn save(
        &self,
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
    ) -> io::Result<()> {
        let facts = self
            .traffic
            .aggregate
            .facts(TimeWindow {
                from_ms: state.layout.minute_from(),
                to_ms: i64::MAX,
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(aggregate_error)?;
        crate::ingest::publish_file(
            ingest.directory(),
            &format!("projection-{generation}.json.zst"),
            |writer| {
                let encoder = zstd::stream::write::Encoder::new(writer, 1)?;
                let mut buffered = BufWriter::with_capacity(128 * 1024, encoder);
                serde_json::to_writer(
                    &mut buffered,
                    &(
                        1u32,
                        generation,
                        state,
                        &self.devices,
                        &self.device_last_traffic_seen,
                        self.sessions.values().collect::<Vec<_>>(),
                        self.evidence_count,
                        self.traffic.next_correction_id,
                        facts,
                    ),
                )?;
                buffered.flush()?;
                buffered
                    .into_inner()
                    .map_err(io::IntoInnerError::into_error)?
                    .finish()?;
                Ok(())
            },
        )
    }

    fn restore(
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
        contribution_limit: NonZeroUsize,
    ) -> io::Result<Self> {
        let dir = ingest.directory();
        let reader: Box<dyn io::Read> =
            match File::open(dir.join(format!("projection-{generation}.json.zst"))) {
                Ok(file) => Box::new(BufReader::new(zstd::stream::read::Decoder::new(file)?)),
                Err(error) if error.kind() == ErrorKind::NotFound => Box::new(BufReader::new(
                    File::open(dir.join(format!("projection-{generation}.json")))?,
                )),
                Err(error) => return Err(error),
            };
        let (
            version,
            saved_generation,
            saved_state,
            devices,
            device_last_traffic_seen,
            sessions,
            evidence_count,
            next_correction_id,
            facts,
        ): (
            u32,
            u64,
            ArchiveState,
            _,
            _,
            Vec<Session>,
            u64,
            u64,
            Vec<TrafficFact>,
        ) = serde_json::from_reader(reader)?;
        if version != 1 || saved_generation != generation || saved_state != state {
            return Err(invalid("projection checkpoint does not match its manifest"));
        }
        let mut projection = Self {
            devices,
            device_last_traffic_seen,
            evidence_count,
            traffic: TrafficProjection {
                layout: state.layout,
                contribution_limit,
                next_correction_id,
                ..TrafficProjection::default()
            },
            ..Self::default()
        };
        for mut session in sessions {
            let key = session.fact.key;
            if session.has_traffic() {
                let gateway = ingest
                    .resolve(Gateway, key.gateway_id.0)
                    .ok_or_else(|| invalid("missing session gateway"))?;
                session.cursor_id = Some(session_id_string(&key, gateway).into());
                projection
                    .sessions_by_last_seen
                    .insert(session.last_seen_key(), key);
            }
            if session.fact.ended_at_ms.is_none()
                && let Some(policy_key) = session.policy_lifecycle_key()
            {
                projection.sessions_by_policy_flow.insert(policy_key, key);
            }
            projection
                .sessions_by_remote_ip
                .entry(key.remote_ip)
                .or_default()
                .push(key);
            if projection.sessions.insert(key, session).is_some() {
                return Err(invalid("duplicate session in projection checkpoint"));
            }
        }
        for fact in facts {
            projection
                .traffic
                .aggregate
                .apply_fact(&fact)
                .map_err(aggregate_error)?;
        }
        Ok(projection)
    }

    /// Remove a session together with every derived index entry.
    fn remove_session(&mut self, key: FlowSessionKey) -> bool {
        let Some(session) = self.sessions.remove(&key) else {
            return false;
        };
        if session.cursor_id.is_some() {
            self.sessions_by_last_seen.remove(&session.last_seen_key());
        }
        let empty = if let Some(keys) = self.sessions_by_remote_ip.get_mut(&key.remote_ip) {
            keys.retain(|candidate| candidate != &key);
            keys.is_empty()
        } else {
            false
        };
        if empty {
            self.sessions_by_remote_ip.remove(&key.remote_ip);
        }
        if let Some(policy_key) = session.policy_lifecycle_key()
            && self.sessions_by_policy_flow.get(&policy_key) == Some(&key)
        {
            self.sessions_by_policy_flow.remove(&policy_key);
        }
        true
    }

    /// Delete legacy ghost sessions that never carried traffic and hold no
    /// retained evidence. This must run only after the journal tail has been
    /// fully replayed: `Event::Evidence` resolves its target session during
    /// replay and would fail if the ghost were removed first.
    fn prune_zero_traffic_ghosts(&mut self) -> usize {
        let ghosts: Vec<FlowSessionKey> = self
            .sessions
            .iter()
            .filter(|(_, session)| !session.has_traffic() && session.contributions.is_empty())
            .map(|(key, _)| *key)
            .collect();
        let removed = ghosts.len();
        for key in ghosts {
            self.remove_session(key);
        }
        removed
    }

    fn evict_sessions(&mut self, now: u64, days: u32) -> bool {
        let correction_cutoff = now.saturating_sub(crate::aggregate::ATTRIBUTION_WINDOW_MS as u64);
        let stale_cutoff = now.saturating_sub(self.stale_open_grace_ms);
        let recent_evidence = |session: &Session| {
            session
                .contributions
                .iter()
                .any(|(_, at, _)| *at >= correction_cutoff as i64)
        };
        let mut doomed = HashSet::new();
        if days != 0 {
            let cutoff = now.saturating_sub(u64::from(days) * 86_400_000);
            for (key, session) in &self.sessions {
                let seen = session.fact.ended_at_ms.map_or_else(
                    || session.fact.last_seen_at_ms,
                    |end| end.max(session.fact.last_seen_at_ms),
                );
                if seen < cutoff && seen < correction_cutoff && !recent_evidence(session) {
                    doomed.insert(*key);
                }
            }
        }
        // Open sessions unseen for longer than the grace period are stale even
        // when age-based retention is disabled. They are deleted rather than
        // given a fabricated `ended_at_ms`.
        for (key, session) in &self.sessions {
            if session.fact.ended_at_ms.is_none()
                && session.fact.last_seen_at_ms < stale_cutoff
                && session.fact.last_seen_at_ms < correction_cutoff
                && !recent_evidence(session)
            {
                doomed.insert(*key);
            }
        }
        // Hard cap: evict ended rows first, then the least recently seen open
        // rows. Anything still inside the attribution window is protected.
        let remaining = self.sessions.len().saturating_sub(doomed.len());
        if remaining > self.max_sessions {
            let mut candidates: Vec<(bool, u64, FlowSessionKey)> = self
                .sessions
                .iter()
                .filter(|(key, session)| {
                    !doomed.contains(key)
                        && session.fact.last_seen_at_ms < correction_cutoff
                        && !recent_evidence(session)
                })
                .map(|(key, session)| {
                    (
                        session.fact.ended_at_ms.is_none(),
                        session.fact.last_seen_at_ms,
                        *key,
                    )
                })
                .collect();
            candidates.sort_unstable_by_key(|(open, seen, _)| (*open, *seen));
            let excess = remaining - self.max_sessions;
            for (_, _, key) in candidates.into_iter().take(excess) {
                doomed.insert(key);
            }
        }
        if doomed.is_empty() {
            return false;
        }
        for key in doomed {
            self.remove_session(key);
        }
        true
    }

    fn apply(
        &mut self,
        ingest: &DurabilityPipeline,
        event: Event,
        ts_ms: i64,
        archive: Option<&ArchiveRead<'_>>,
    ) -> io::Result<()> {
        let received_at = u64::try_from(ts_ms).map_err(invalid)?;
        match event {
            Event::Batch {
                gateway,
                boot,
                sent_at_ms,
                devices,
                flows,
            } => {
                for device in devices {
                    self.devices.insert(DeviceId(id(ingest, Device, &device)?));
                }
                let gateway_id = GatewayId(id(ingest, Gateway, &gateway)?);
                let boot_id = BootId(id(ingest, Boot, &boot)?);
                for flow in flows {
                    let key = flow.key(gateway_id, received_at)?;
                    let delta_has_traffic =
                        has_traffic(flow.upload_bytes, flow.download_bytes, flow.packets);
                    // Traffic always belongs to its exact lifetime key, and so
                    // does any event whose exact key already exists. A
                    // zero-traffic lifecycle event must never fabricate a
                    // session; resolve it against a legacy lifetime or drop it.
                    let target = if delta_has_traffic || self.sessions.contains_key(&key) {
                        Some(key)
                    } else {
                        self.match_lifecycle_target(ingest, boot_id, &flow, &key)?
                    };
                    let Some(key) = target else { continue };
                    let device_id = device_value(&gateway, &flow.mac)
                        .and_then(|value| ingest.dictionary_id(Device, &value))
                        .map(DeviceId)
                        .filter(|device| self.devices.contains(device))
                        .unwrap_or(DeviceId::UNIDENTIFIED);
                    let event_at_ms = flow.event_at_ms(sent_at_ms)?;
                    let session = match self.sessions.entry(key) {
                        std::collections::hash_map::Entry::Vacant(entry) => {
                            debug_assert!(
                                delta_has_traffic,
                                "zero-traffic lifecycle events never create sessions"
                            );
                            self.sessions_by_remote_ip
                                .entry(key.remote_ip)
                                .or_default()
                                .push(key);
                            entry.insert(Session::new(key))
                        }
                        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    };
                    let policy_flow = if flow.policy_flow_id.is_empty() {
                        None
                    } else {
                        Some(PolicyFlowRef {
                            boot_id,
                            flow_id: PolicyFlowId(id(ingest, PolicyFlow, &flow.policy_flow_id)?),
                        })
                    };
                    session.fact.policy_flow = policy_flow.or(session.fact.policy_flow);
                    if delta_has_traffic && device_id != DeviceId::UNIDENTIFIED {
                        session.fact.device_id = device_id;
                    }
                    session.fact.scope = FlowScope::try_from(flow.scope).map_err(invalid)?;
                    session.path_type = flow.path_type;
                    session.nat = flow.nat;
                    session.source_segment.clone_from(&flow.source_segment);
                    session
                        .destination_segment
                        .clone_from(&flow.destination_segment);
                    session.fact.revision += 1;
                    let lifecycle = FlowLifecycle::try_from(flow.lifecycle).map_err(invalid)?;
                    if lifecycle == FlowLifecycle::Ended {
                        let ended_at = nonzero_or(flow.last_seen_at_ms, received_at);
                        session.fact.ended_at_ms =
                            Some(session.fact.ended_at_ms.unwrap_or(0).max(ended_at));
                    }
                    session.fact.lifecycle = if session.fact.ended_at_ms.is_some() {
                        FlowLifecycle::Ended
                    } else {
                        lifecycle
                    };
                    session.merge(ingest, &flow.attribution, ts_ms, &mut self.traffic, archive)?;
                    if delta_has_traffic {
                        let previous = session.fact.last_seen_at_ms;
                        session.add(ingest, &flow, event_at_ms, &mut self.traffic, archive)?;
                        if session.cursor_id.is_none() || previous != session.fact.last_seen_at_ms {
                            if let Some(cursor_id) = &session.cursor_id {
                                self.sessions_by_last_seen.remove(&(
                                    last_seen_sort_value(previous),
                                    Some(Arc::clone(cursor_id)),
                                ));
                            } else {
                                session.cursor_id =
                                    Some(session_id_string(&session.fact.key, &gateway).into());
                            }
                            self.sessions_by_last_seen
                                .insert(session.last_seen_key(), key);
                        }
                        if session.fact.device_id != DeviceId::UNIDENTIFIED {
                            let entry = self
                                .device_last_traffic_seen
                                .entry(session.fact.device_id)
                                .or_insert(0);
                            *entry = (*entry).max(session.fact.last_seen_at_ms);
                        }
                    }
                    // Keep the policy-flow lifecycle index in sync with the
                    // session's ended state. Field-disjoint borrows keep
                    // `session` alive while touching the index.
                    match session.policy_lifecycle_key() {
                        Some(policy_key) if session.fact.ended_at_ms.is_some() => {
                            if self.sessions_by_policy_flow.get(&policy_key) == Some(&key) {
                                self.sessions_by_policy_flow.remove(&policy_key);
                            }
                        }
                        Some(policy_key) => {
                            self.sessions_by_policy_flow.insert(policy_key, key);
                        }
                        None => {}
                    }
                }
            }
            Event::Evidence { gateway, flow } => {
                let key = self
                    .evidence_target(ingest, &gateway, &flow)?
                    .ok_or_else(|| invalid("committed evidence has no matching session"))?;
                let session = self.sessions.get_mut(&key).expect("matched session");
                session.merge(ingest, &flow.attribution, ts_ms, &mut self.traffic, archive)?;
                session.fact.revision += 1;
                self.evidence_count += 1;
            }
        }
        Ok(())
    }

    /// Resolve a zero-traffic lifecycle event to an existing session.
    ///
    /// L1 (exact key) is handled by the caller. L2 matches the agent policy
    /// flow; L3 falls back to an exact legacy tuple match that is unique among
    /// un-ended sessions. Zero or multiple L3 candidates are dropped instead
    /// of guessing, and counted for observability.
    fn match_lifecycle_target(
        &mut self,
        ingest: &DurabilityPipeline,
        boot_id: BootId,
        flow: &Flow,
        key: &FlowSessionKey,
    ) -> io::Result<Option<FlowSessionKey>> {
        // L2: the event names a policy flow, so match on that identity only.
        if !flow.policy_flow_id.is_empty() {
            let Some(flow_id) = ingest.dictionary_id(PolicyFlow, &flow.policy_flow_id) else {
                return Ok(None);
            };
            let policy_key = PolicyLifecycleKey {
                gateway_id: key.gateway_id,
                boot_id,
                flow_id: PolicyFlowId(flow_id),
                direction: key.direction,
            };
            let matched = self.sessions_by_policy_flow.get(&policy_key).copied();
            return Ok(matched.filter(|matched| {
                self.sessions
                    .get(matched)
                    .is_some_and(|session| session.fact.ended_at_ms.is_none())
            }));
        }
        // L3: no policy identity, so only an unambiguous legacy tuple match is
        // safe.
        let mut matched = None;
        let mut candidates = 0usize;
        for candidate in self
            .sessions_by_remote_ip
            .get(&key.remote_ip)
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let Some(session) = self.sessions.get(candidate) else {
                continue;
            };
            if session.fact.ended_at_ms.is_some() || !same_lifetime_tuple(candidate, key) {
                continue;
            }
            candidates += 1;
            matched = Some(*candidate);
            if candidates > 1 {
                break;
            }
        }
        match candidates {
            1 => Ok(matched),
            _ => {
                self.ambiguous_legacy_lifecycle_dropped += 1;
                Ok(None)
            }
        }
    }

    fn evidence_target(
        &self,
        ingest: &DurabilityPipeline,
        gateway: &str,
        flow: &Flow,
    ) -> io::Result<Option<FlowSessionKey>> {
        let Some(gateway_id) = ingest.dictionary_id(Gateway, gateway) else {
            return Ok(None);
        };
        let key = flow.key(GatewayId(gateway_id), flow.started_at_ms)?;
        Ok(self
            .sessions
            .get(&key)
            .filter(|session| {
                flow.policy_flow_id.is_empty()
                    || session.fact.policy_flow.is_none_or(|policy| {
                        Some(policy.flow_id.0)
                            == ingest.dictionary_id(PolicyFlow, &flow.policy_flow_id)
                    })
            })
            .map(|_| key))
    }
}

impl Session {
    fn has_traffic(&self) -> bool {
        has_traffic(
            self.fact.upload_bytes,
            self.fact.download_bytes,
            self.fact.packets,
        )
    }

    fn policy_lifecycle_key(&self) -> Option<PolicyLifecycleKey> {
        self.fact.policy_flow.map(|policy| PolicyLifecycleKey {
            gateway_id: self.fact.key.gateway_id,
            boot_id: policy.boot_id,
            flow_id: policy.flow_id,
            direction: self.fact.key.direction,
        })
    }

    fn record(&self) -> FlowSessionRecord<'_> {
        FlowSessionRecord {
            fact: &self.fact,
            attribution: &self.attribution,
            path_type: self.path_type,
            nat: self.nat,
            source_segment: &self.source_segment,
            destination_segment: &self.destination_segment,
        }
    }

    fn traffic(&self) -> [u64; 3] {
        [
            self.fact.upload_bytes,
            self.fact.download_bytes,
            self.fact.packets,
        ]
    }

    fn last_seen_key(&self) -> LastSeenKey {
        (
            last_seen_sort_value(self.fact.last_seen_at_ms),
            self.cursor_id.clone(),
        )
    }

    fn new(key: FlowSessionKey) -> Self {
        Self {
            cursor_id: None,
            fact: FlowSessionFact {
                key,
                policy_flow: None,
                scope: FlowScope::Unspecified,
                last_seen_at_ms: key.started_at_ms,
                ended_at_ms: None,
                lifecycle: FlowLifecycle::Unspecified,
                device_id: DeviceId::UNIDENTIFIED,
                application_id: ApplicationId(0),
                category_id: CategoryId(0),
                organization_id: OrganizationId(0),
                protocol_id: ProtocolId(0),
                domain_id: DomainId(0),
                upload_bytes: 0,
                download_bytes: 0,
                packets: 0,
                revision: 0,
            },
            attribution: FlowAttribution::default(),
            path_type: 0,
            nat: 0,
            source_segment: String::new(),
            destination_segment: String::new(),
            contributions: VecDeque::new(),
            traffic_event_count: 0,
            dropped_contributions: 0,
        }
    }

    fn merge(
        &mut self,
        ingest: &DurabilityPipeline,
        incoming: &FlowAttribution,
        observed_at_ms: i64,
        traffic: &mut TrafficProjection,
        archive: Option<&ArchiveRead<'_>>,
    ) -> io::Result<()> {
        if !self.attribution.merge(incoming) && self.fact.application_id.0 != 0 {
            return Ok(());
        }
        let attr = &self.attribution;
        self.fact.application_id = ApplicationId(id(ingest, Application, &attr.application_id)?);
        self.fact.category_id = CategoryId(id(ingest, Category, &attr.category_id)?);
        self.fact.organization_id =
            OrganizationId(id(ingest, Organization, &attr.organization_id)?);
        self.fact.protocol_id = ProtocolId(id(ingest, Protocol, &attr.protocol_id)?);
        self.fact.domain_id = DomainId(
            attr.domain
                .as_deref()
                .map_or(Ok(0), |domain| id(ingest, Domain, domain))?,
        );
        for (_, event_at, previous) in &mut self.contributions {
            let Some((tier, start)) = traffic.layout.bucket(*event_at)? else {
                continue;
            };
            // The event time remains stable when its aggregate bucket rolls out.
            previous.bucket_start_ms = start;
            previous.bucket_ms = tier.bucket_ms();
            let updated = TrafficFact {
                application_id: self.fact.application_id,
                category_id: self.fact.category_id,
                organization_id: self.fact.organization_id,
                protocol_id: self.fact.protocol_id,
                domain_id: self.fact.domain_id,
                ..previous.clone()
            };
            if *previous != updated {
                traffic.prepare_archive_bucket(archive, tier, start)?;
                transfer(
                    &mut traffic.aggregate,
                    &mut traffic.next_correction_id,
                    *event_at,
                    observed_at_ms,
                    previous,
                    &updated,
                )?;
                *previous = updated;
            }
        }
        Ok(())
    }

    fn add(
        &mut self,
        ingest: &DurabilityPipeline,
        flow: &Flow,
        event_at_ms: i64,
        projection: &mut TrafficProjection,
        archive: Option<&ArchiveRead<'_>>,
    ) -> io::Result<()> {
        let mut traffic = self.traffic();
        add_traffic(&mut traffic, flow.traffic())?;
        [
            self.fact.upload_bytes,
            self.fact.download_bytes,
            self.fact.packets,
        ] = traffic;
        self.fact.last_seen_at_ms = self
            .fact
            .last_seen_at_ms
            .max(u64::try_from(event_at_ms).map_err(invalid)?);
        let limit = projection.contribution_limit.get();
        self.traffic_event_count += 1;
        let oldest = self.traffic_event_count.saturating_sub(limit as u64);
        // Expired deltas still advance the window so maintenance and reopen
        // evict the same retained facts as live ingestion, even out of order.
        if self
            .contributions
            .front()
            .is_some_and(|(ordinal, _, _)| *ordinal <= oldest)
        {
            self.contributions.pop_front();
            self.dropped_contributions += 1;
            if self.dropped_contributions == 1 {
                tracing::warn!(
                    session = ?self.fact.key,
                    limit,
                    "session contribution limit reached; future evidence will not revise evicted traffic"
                );
            }
        }
        let Some((tier, bucket_start_ms)) = projection.layout.bucket(event_at_ms)? else {
            return Ok(());
        };
        let fact = TrafficFact {
            gateway_id: self.fact.key.gateway_id,
            scope: self.fact.scope,
            direction: self.fact.key.direction,
            protocol: self.fact.key.protocol,
            ip_version: self.fact.key.ip_version,
            device_id: self.fact.device_id,
            application_id: self.fact.application_id,
            category_id: self.fact.category_id,
            organization_id: self.fact.organization_id,
            protocol_id: self.fact.protocol_id,
            domain_id: self.fact.domain_id,
            remote_ip_id: RemoteIpId(id(ingest, RemoteIp, &flow.remote_ip.to_string())?),
            upload_bytes: flow.upload_bytes,
            download_bytes: flow.download_bytes,
            packets: flow.packets,
            flow_count: 1,
            bucket_start_ms,
            bucket_ms: tier.bucket_ms(),
        };
        projection.prepare_archive_bucket(archive, tier, bucket_start_ms)?;
        projection
            .aggregate
            .apply_fact(&fact)
            .map_err(aggregate_error)?;
        let capacity = self.contributions.capacity();
        if self.contributions.len() == capacity {
            let next = capacity.saturating_mul(2).max(1).min(limit);
            self.contributions.reserve_exact(next - capacity);
        }
        self.contributions
            .push_back((self.traffic_event_count, event_at_ms, fact));
        Ok(())
    }
}

fn transfer(
    aggregate: &mut HotAggregator,
    next_id: &mut u64,
    event_at_ms: i64,
    observed_at_ms: i64,
    previous: &TrafficFact,
    updated: &TrafficFact,
) -> io::Result<()> {
    for (counter, amount) in [
        (Counter::UploadBytes, previous.upload_bytes),
        (Counter::DownloadBytes, previous.download_bytes),
        (Counter::Packets, previous.packets),
        (Counter::FlowCount, previous.flow_count),
    ] {
        if amount == 0 {
            continue;
        }
        let debit = Correction {
            correction_id: *next_id,
            target: FactRef {
                fact: previous.into(),
                counter,
            },
            delta: -i128::from(amount),
            version: 1,
            observed_at_ms,
        };
        let credit = Correction {
            correction_id: *next_id + 1,
            target: FactRef {
                fact: updated.into(),
                counter,
            },
            delta: i128::from(amount),
            ..debit
        };
        let mut result = aggregate.apply_attribution(event_at_ms, &debit, &credit);
        if result == Err(AggregateError::CorrectionCapacity) {
            // The durable journal owns replay and supplies each event once.
            // This projection never resubmits an earlier correction ID.
            aggregate.reset_correction_log();
            result = aggregate.apply_attribution(event_at_ms, &debit, &credit);
        }
        result.map_err(aggregate_error)?;
        *next_id += 2;
    }
    Ok(())
}

fn id(ingest: &DurabilityPipeline, kind: DictionaryKind, value: &str) -> io::Result<u64> {
    ingest
        .dictionary_id(kind, value)
        .ok_or_else(|| invalid(format!("missing {kind:?} dictionary reference")))
}

fn parse_ip(bytes: &[u8]) -> io::Result<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Ok(Ipv4Addr::from(octets).into())
    } else {
        let octets = <[u8; 16]>::try_from(bytes).map_err(invalid)?;
        Ok(Ipv6Addr::from(octets).into())
    }
}

fn device_value(gateway: &str, mac: &[u8]) -> Option<String> {
    (mac.len() == 6).then(|| format!("{gateway}:{mac:02x?}"))
}

fn nonzero_or(value: u64, fallback: u64) -> u64 {
    if value == 0 { fallback } else { value }
}

/// Compare every flow-key field except the lifetime start, which is exactly
/// what is untrustworthy for legacy zero-traffic lifecycle events.
fn same_lifetime_tuple(a: &FlowSessionKey, b: &FlowSessionKey) -> bool {
    a.gateway_id == b.gateway_id
        && a.ip_version == b.ip_version
        && a.protocol == b.protocol
        && a.client_ip == b.client_ip
        && a.client_port == b.client_port
        && a.remote_ip == b.remote_ip
        && a.remote_port == b.remote_port
        && a.direction == b.direction
}

fn add_traffic(totals: &mut [u64; 3], counts: [u64; 3]) -> io::Result<()> {
    for (total, delta) in totals.iter_mut().zip(counts) {
        *total = total
            .checked_add(delta)
            .ok_or_else(|| invalid("session counter overflow"))?;
    }
    Ok(())
}

fn aggregate_error(error: AggregateError) -> io::Error {
    invalid(format!("hot aggregate: {error:?}"))
}

fn invalid(error: impl ToString) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests;
