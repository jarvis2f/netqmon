use super::*;

fn hot_contrib_trim_order(
    key: &FlowSessionKey,
) -> (u64, u8, u8, IpAddr, u16, IpAddr, u16, i32, u64) {
    (
        key.gateway_id.0,
        key.ip_version as u8,
        key.protocol,
        key.client_ip,
        key.client_port,
        key.remote_ip,
        key.remote_port,
        key.direction as i32,
        key.started_at_ms,
    )
}

pub(super) struct Projection {
    pub(super) traffic: TrafficProjection,
    pub(super) insights: InsightMinutes,
    pub(super) devices: HashSet<DeviceId>,
    pub(super) sessions: HashMap<FlowSessionKey, Session>,
    pub(super) sessions_by_last_seen: BTreeMap<LastSeenKey, FlowSessionKey>,
    pub(super) device_last_traffic_seen: HashMap<DeviceId, u64>,
    pub(super) sessions_by_remote_ip: HashMap<IpAddr, Vec<FlowSessionKey>>,
    pub(super) sessions_by_policy_flow: HashMap<PolicyLifecycleKey, FlowSessionKey>,
    pub(super) summaries: SessionSummaries,
    pub(super) has_archived_sessions: bool,
    pub(super) uncheckpointed_session_recalls: bool,
    pub(super) evidence_count: u64,
    pub(super) ambiguous_legacy_lifecycle_dropped: u64,
    pub(super) max_sessions: usize,
    pub(super) stale_open_grace_ms: u64,
    pub(super) hot_sessions_bytes_total: u64,
    pub(super) hot_contributions_total: u64,
}

impl Default for Projection {
    fn default() -> Self {
        Self {
            traffic: TrafficProjection::default(),
            insights: InsightMinutes::bounded_default(),
            devices: HashSet::new(),
            sessions: HashMap::new(),
            sessions_by_last_seen: BTreeMap::new(),
            device_last_traffic_seen: HashMap::new(),
            sessions_by_remote_ip: HashMap::new(),
            sessions_by_policy_flow: HashMap::new(),
            summaries: SessionSummaries::default(),
            has_archived_sessions: false,
            uncheckpointed_session_recalls: false,
            evidence_count: 0,
            ambiguous_legacy_lifecycle_dropped: 0,
            max_sessions: MAX_SESSIONS,
            stale_open_grace_ms: STALE_OPEN_GRACE_MS,
            hot_sessions_bytes_total: 0,
            hot_contributions_total: 0,
        }
    }
}

pub(super) struct TrafficProjection {
    pub(super) behavior: Option<Box<BehaviorChanges>>,
    pub(super) layout: TierLayout,
    pub(super) aggregate: HotAggregator,
    pub(super) dirty_archive: BTreeSet<i64>,
    pub(super) next_correction_id: u64,
    pub(super) contribution_limit: NonZeroUsize,
}

impl Default for TrafficProjection {
    fn default() -> Self {
        Self {
            behavior: None,
            layout: TierLayout::default(),
            aggregate: HotAggregator::default(),
            dirty_archive: BTreeSet::new(),
            next_correction_id: 0,
            contribution_limit: NonZeroUsize::new(DEFAULT_CONTRIBUTION_LIMIT).unwrap(),
        }
    }
}

pub(super) struct ArchiveRead<'a> {
    pub(super) archive: &'a Archive,
    pub(super) snapshot: OnceCell<Option<Snapshot>>,
}

pub(super) struct SessionArchiveRead<'a> {
    pub(super) archive: Option<&'a SessionArchive>,
    pub(super) snapshot: OnceCell<Option<ColdQuerySnapshot<SessionArchiveState>>>,
}

impl<'a> SessionArchiveRead<'a> {
    pub(super) fn new(archive: Option<&'a SessionArchive>) -> Self {
        Self {
            archive,
            snapshot: OnceCell::new(),
        }
    }

    pub(super) fn snapshot(&self) -> io::Result<Option<&ColdQuerySnapshot<SessionArchiveState>>> {
        if let Some(snapshot) = self.snapshot.get() {
            return Ok(snapshot.as_ref());
        }
        let snapshot = self
            .archive
            .map(SessionArchive::pin_for_query)
            .transpose()?
            .flatten();
        Ok(self.snapshot.get_or_init(|| snapshot).as_ref())
    }

    pub(super) fn load(
        &self,
        ingest: &DurabilityPipeline,
        gateway: &str,
        key: FlowSessionKey,
    ) -> io::Result<Option<Session>> {
        let Some((archive, snapshot)) = self.archive.zip(self.snapshot()?) else {
            return Ok(None);
        };
        let session_id = session_id_string(&key, gateway);
        archive
            .lookup_session_for_gateway_in_snapshot(snapshot, &session_id, key.gateway_id.0)?
            .map(|row| Session::from_cold_row(ingest, session_id, key, row))
            .transpose()
    }
}

pub(super) enum SessionBaselines<'a> {
    Prepared(HashMap<FlowSessionKey, Session>),
    Archive(SessionArchiveRead<'a>),
}

impl SessionBaselines<'_> {
    pub(super) fn take(
        &mut self,
        ingest: &DurabilityPipeline,
        gateway: &str,
        key: FlowSessionKey,
    ) -> io::Result<Option<Session>> {
        match self {
            Self::Prepared(sessions) => Ok(sessions.remove(&key)),
            Self::Archive(archive) => archive.load(ingest, gateway, key),
        }
    }
}

impl ArchiveRead<'_> {
    pub(super) fn snapshot_opt(&self) -> io::Result<Option<&Snapshot>> {
        if let Some(snapshot) = self.snapshot.get() {
            return Ok(snapshot.as_ref());
        }
        let snapshot = self.archive.snapshot()?;
        Ok(self.snapshot.get_or_init(|| snapshot).as_ref())
    }

    pub(super) fn snapshot(&self) -> io::Result<&Snapshot> {
        self.snapshot_opt()?
            .ok_or_else(|| invalid("archive manifest is missing"))
    }

    pub(super) fn checkpoint(&self) -> io::Result<Option<u64>> {
        Ok(self.snapshot_opt()?.and_then(Snapshot::checkpoint))
    }
}

impl TrafficProjection {
    pub(super) fn archive_state(&self, layout: TierLayout, through: Option<u64>) -> ArchiveState {
        ArchiveState {
            layout,
            through,
            contribution_limit: Some(self.contribution_limit),
        }
    }

    pub(super) fn unload_archive(&mut self) {
        self.aggregate.unload_before(self.layout.hot_minute_from());
        self.aggregate.clear_dirty();
        self.dirty_archive.clear();
    }

    pub(super) fn prepare_archive_bucket(
        &mut self,
        archive: Option<&ArchiveRead<'_>>,
        tier: Tier,
        start: i64,
    ) -> io::Result<()> {
        if tier == Tier::Minute && start >= self.layout.hot_minute_from() {
            self.dirty_archive.insert(start);
            return Ok(());
        }
        if self.dirty_archive.contains(&start) {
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

pub(super) struct FilteredContributions<'a> {
    pub(super) map: &'a HotContributionMap,
    pub(super) min_minute_start_ms: i64,
    pub(super) cool_before_ms: Option<i64>,
}

impl Serialize for FilteredContributions<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.map.0.iter().filter(|(key, value)| {
            key.minute_start_ms >= self.min_minute_start_ms
                && self
                    .cool_before_ms
                    .is_none_or(|cutoff| value.total.max_event_at_ms >= cutoff)
        }))
    }
}

#[derive(Serialize)]
pub(super) struct SerializedSession<'a> {
    pub(super) fact: &'a FlowSessionFact,
    pub(super) attribution: &'a FlowAttribution,
    pub(super) path_type: i32,
    pub(super) nat: i32,
    pub(super) source_segment: &'a str,
    pub(super) destination_segment: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) recent_evidence_at_ms: Option<i64>,
    pub(super) contributions: FilteredContributions<'a>,
    pub(super) dropped_contributions: u64,
}

pub(super) struct SessionValues<'a> {
    pub(super) sessions: &'a HashMap<FlowSessionKey, Session>,
    pub(super) min_minute_start_ms: i64,
    pub(super) cool_before_ms: Option<i64>,
    pub(super) excluded_sessions: &'a HashSet<FlowSessionKey>,
}

impl Serialize for SessionValues<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = self
            .sessions
            .keys()
            .filter(|key| !self.excluded_sessions.contains(key))
            .count();
        let mut seq = serializer.serialize_seq(Some(len))?;
        for (key, session) in self.sessions {
            if self.excluded_sessions.contains(key) {
                continue;
            }
            seq.serialize_element(&SerializedSession {
                fact: &session.fact,
                attribution: &session.attribution,
                path_type: session.path_type,
                nat: session.nat,
                source_segment: &session.source_segment,
                destination_segment: &session.destination_segment,
                recent_evidence_at_ms: session.recent_evidence_at_ms,
                contributions: FilteredContributions {
                    map: &session.contributions,
                    min_minute_start_ms: self.min_minute_start_ms,
                    cool_before_ms: self.cool_before_ms,
                },
                dropped_contributions: session.dropped_contributions,
            })?;
        }
        seq.end()
    }
}

pub(super) struct FactValues<I>(pub(super) std::cell::RefCell<I>);

impl<I> Serialize for FactValues<I>
where
    I: Iterator<Item = Result<TrafficFact, AggregateError>>,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(None)?;
        for fact in self.0.borrow_mut().by_ref() {
            seq.serialize_element(
                &fact.map_err(|error| serde::ser::Error::custom(aggregate_error(error)))?,
            )?;
        }
        seq.end()
    }
}

#[derive(Default)]
pub(super) struct ColdOverlay {
    pub(super) devices: BTreeMap<DeviceId, BTreeSet<u64>>,
}

impl ColdOverlay {
    pub(super) fn from_sessions(
        sessions: &HashMap<FlowSessionKey, Session>,
        excluded: &HashSet<FlowSessionKey>,
    ) -> Self {
        let mut overlay = Self::default();
        for key in excluded {
            let Some(session) = sessions.get(key) else {
                continue;
            };
            if session.cursor_id.is_none() || !session.has_traffic() {
                continue;
            }
            if session.fact.device_id != DeviceId::UNIDENTIFIED {
                overlay
                    .devices
                    .entry(session.fact.device_id)
                    .or_default()
                    .insert(session.fact.last_seen_at_ms);
            }
        }
        overlay
    }

    pub(super) fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

enum SummariesRef<'a> {
    Plain(&'a SessionSummaries),
    Overlay(SummariesView<'a>),
}

impl Serialize for SummariesRef<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Plain(summaries) => summaries.serialize(serializer),
            Self::Overlay(view) => view.serialize(serializer),
        }
    }
}

/// Serializes `SessionSummaries` with `ColdOverlay` applied, without cloning
/// the cold indexes. The emitted JSON has the same shape as the plain
/// `Serialize` derive; arrays that back sets may be ordered differently and a
/// checkpoint may retain up to `|excluded|` extra cold rows.
pub(super) struct SummariesView<'a> {
    base: &'a SessionSummaries,
    overlay: &'a ColdOverlay,
}

impl Serialize for SummariesView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("SessionSummaries", 6)?;
        state.serialize_field("app_org", &self.base.app_org)?;
        state.serialize_field("dest_meta", &self.base.dest_meta)?;
        state.serialize_field("org_stats", &self.base.org_stats)?;
        state.serialize_field("proto_stats", &self.base.proto_stats)?;
        state.serialize_field(
            "device_last_traffic",
            &DeviceLastTrafficView {
                base: &self.base.device_last_traffic,
                overlay: &self.overlay.devices,
            },
        )?;
        state.serialize_field("app_classification", &self.base.app_classification)?;
        state.end()
    }
}

struct DeviceLastTrafficView<'a> {
    base: &'a DeviceLastTrafficSummary,
    overlay: &'a BTreeMap<DeviceId, BTreeSet<u64>>,
}

impl Serialize for DeviceLastTrafficView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("DeviceLastTrafficSummary", 1)?;
        state.serialize_field(
            "entries",
            &DeviceEntriesView {
                base: self.base,
                overlay: self.overlay,
            },
        )?;
        state.end()
    }
}

struct DeviceEntriesView<'a> {
    base: &'a DeviceLastTrafficSummary,
    overlay: &'a BTreeMap<DeviceId, BTreeSet<u64>>,
}

impl Serialize for DeviceEntriesView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        for (device, timestamps) in &self.base.entries {
            if let Some(extra) = self.overlay.get(device) {
                let mut merged = timestamps.clone();
                merged.extend(extra.iter().copied());
                map.serialize_entry(device, &merged)?;
            } else {
                map.serialize_entry(device, timestamps)?;
            }
        }
        for (device, timestamps) in self.overlay {
            if !self.base.entries.contains_key(device) {
                map.serialize_entry(device, timestamps)?;
            }
        }
        map.end()
    }
}

/// Outcome of one eviction pass.
pub(super) struct EvictionOutcome {
    pub(super) app_clients: Vec<CachedAppClient>,
    /// Traffic-bearing sessions kept because their cold row was not durable.
    pub(super) retained_unarchived: u64,
    /// Session detail dropped only to honour the hard memory ceiling while the
    /// cold archive keeps failing. Rollups keep the bytes.
    pub(super) detail_dropped: u64,
    /// Bytes carried by the dropped detail rows.
    pub(super) dropped_bytes: u64,
    /// Lifetime span of the dropped rows, for the durable coverage marker.
    pub(super) dropped_first_ms: i64,
    pub(super) dropped_last_ms: i64,
}

/// Sessions the degraded ceiling would drop if the loss intent can be recorded
/// durably. Planning is separate from removal so the marker can be written
/// ahead of the drop.
pub(super) struct DegradedDropPlan {
    pub(super) keys: Vec<FlowSessionKey>,
    pub(super) delta: DetailLossDelta,
}

impl Projection {
    #[cfg(test)]
    pub(super) fn save(
        &self,
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
    ) -> io::Result<()> {
        self.save_filtered(ingest, generation, state, i64::MIN, None)
    }

    #[cfg(test)]
    pub(super) fn save_filtered(
        &self,
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
        min_minute_start_ms: i64,
        cool_before_ms: Option<i64>,
    ) -> io::Result<()> {
        let excluded_sessions = HashSet::new();
        self.save_filtered_excluding(
            ingest,
            generation,
            state,
            min_minute_start_ms,
            cool_before_ms,
            &excluded_sessions,
        )
    }

    pub(super) fn save_filtered_excluding(
        &self,
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
        min_minute_start_ms: i64,
        cool_before_ms: Option<i64>,
        excluded_sessions: &HashSet<FlowSessionKey>,
    ) -> io::Result<()> {
        let checkpoint_started = std::time::Instant::now();
        crate::ingest::publish_file(
            ingest.directory(),
            &format!("projection-{generation}.json.zst"),
            |writer| {
                let encoder = zstd::stream::write::Encoder::new(writer, 1)?;
                let mut buffered = BufWriter::with_capacity(128 * 1024, encoder);
                let mut serializer = serde_json::Serializer::new(&mut buffered);
                let mut seq = serializer.serialize_seq(Some(11))?;
                seq.serialize_element(&PROJECTION_VERSION)?;
                seq.serialize_element(&generation)?;
                seq.serialize_element(&state)?;
                seq.serialize_element(&self.devices)?;
                seq.serialize_element(&self.device_last_traffic_seen)?;
                seq.serialize_element(&SessionValues {
                    sessions: &self.sessions,
                    min_minute_start_ms,
                    cool_before_ms,
                    excluded_sessions,
                })?;
                seq.serialize_element(&self.evidence_count)?;
                seq.serialize_element(&self.traffic.next_correction_id)?;
                seq.serialize_element(&FactValues(std::cell::RefCell::new(
                    self.traffic.aggregate.facts(TimeWindow {
                        from_ms: state.layout.hot_minute_from(),
                        to_ms: i64::MAX,
                    }),
                )))?;
                seq.serialize_element(&self.insights)?;
                let overlay = if excluded_sessions.is_empty() {
                    ColdOverlay::default()
                } else {
                    ColdOverlay::from_sessions(&self.sessions, excluded_sessions)
                };
                let summaries = if overlay.is_empty() {
                    SummariesRef::Plain(&self.summaries)
                } else {
                    SummariesRef::Overlay(SummariesView {
                        base: &self.summaries,
                        overlay: &overlay,
                    })
                };
                seq.serialize_element(&summaries)?;
                seq.end()?;
                buffered.flush()?;
                buffered
                    .into_inner()
                    .map_err(io::IntoInnerError::into_error)?
                    .finish()?;
                Ok(())
            },
        )
        .map(|()| {
            let path = ingest
                .directory()
                .join(format!("projection-{generation}.json.zst"));
            if let Ok(file) = File::open(&path) {
                crate::page_cache::dontneed(&file);
            }
            tracing::info!(
                target: "netqmon_storage::checkpoint",
                generation,
                total_ms = checkpoint_started.elapsed().as_millis() as u64,
                serialize_compress_write_ms = checkpoint_started.elapsed().as_millis() as u64,
                "projection checkpoint aggregate stage"
            );
        })
    }

    pub(super) fn recompute_hot_totals(&mut self) {
        let mut bytes = 0u64;
        let mut contribs = 0u64;
        for session in self.sessions.values() {
            bytes = bytes.saturating_add(session_estimated_bytes(session));
            contribs = contribs.saturating_add(session.contributions.0.len() as u64);
        }
        self.hot_sessions_bytes_total = bytes;
        self.hot_contributions_total = contribs;
    }

    pub(super) fn hot_sessions_bytes(&self) -> u64 {
        self.hot_sessions_bytes_total
    }

    pub(super) fn projected_hot_session_bytes(
        &self,
        ingest: &DurabilityPipeline,
        gateway_id: GatewayId,
        flows: &[Flow],
        sent_at_ms: u64,
        received_at_ms: u64,
        recalled_sessions: &HashMap<FlowSessionKey, Session>,
    ) -> io::Result<u64> {
        let mut total = recalled_sessions
            .values()
            .fold(self.hot_sessions_bytes(), |total, session| {
                total.saturating_add(session_estimated_bytes(session))
            });
        let mut session_strings = HashMap::new();
        let mut seen_new_contribs = HashSet::new();
        for flow in flows {
            let delta_has_traffic =
                has_traffic(flow.upload_bytes, flow.download_bytes, flow.packets);
            if !delta_has_traffic && !flow.is_zero_traffic_end() {
                continue;
            }
            let key = flow.key(gateway_id, received_at_ms)?;
            let baseline = self
                .sessions
                .get(&key)
                .or_else(|| recalled_sessions.get(&key));
            let first = !session_strings.contains_key(&key);
            let is_new = first && baseline.is_none();
            if is_new && !delta_has_traffic {
                continue;
            }
            let (attribution, attribute_lengths, source_len, destination_len) =
                session_strings.entry(key).or_insert_with(|| {
                    baseline.map_or_else(
                        || (FlowAttribution::default(), [0; 8], 0, 0),
                        |session| {
                            (
                                session.attribution.clone(),
                                attribution_string_lengths(&session.attribution),
                                session.source_segment.len(),
                                session.destination_segment.len(),
                            )
                        },
                    )
                });
            if first && recalled_sessions.contains_key(&key) && delta_has_traffic {
                attribution.merge_prefer_incoming(&flow.attribution);
            } else {
                attribution.merge(&flow.attribution);
            }
            if is_new {
                total = total.saturating_add(projected_flow_session_base_bytes(ingest, &key));
            }
            for (peak, len) in attribute_lengths
                .iter_mut()
                .zip(attribution_string_lengths(attribution))
            {
                total = total.saturating_add(len.saturating_sub(*peak) as u64);
                *peak = (*peak).max(len);
            }
            total = total
                .saturating_add(flow.source_segment.len().saturating_sub(*source_len) as u64)
                .saturating_add(
                    flow.destination_segment
                        .len()
                        .saturating_sub(*destination_len) as u64,
                );
            *source_len = (*source_len).max(flow.source_segment.len());
            *destination_len = (*destination_len).max(flow.destination_segment.len());
            if !delta_has_traffic {
                continue;
            }
            let event_at_ms = flow.event_at_ms(sent_at_ms)?;
            if self.traffic.layout.bucket(event_at_ms)?.is_some() {
                let minute = Tier::Minute.floor(event_at_ms);
                let is_new_contrib =
                    baseline.is_none_or(|session| {
                        ingest
                            .dictionary_id(RemoteIp, &key.remote_ip.to_string())
                            .is_none_or(|id| {
                                !session.contributions.0.contains_key(
                                    &ContributionKey::for_session(session, minute, RemoteIpId(id)),
                                )
                            })
                    });
                if is_new_contrib && seen_new_contribs.insert((key, minute)) {
                    total = total.saturating_add(HOT_CONTRIB_BYTES_PER_ENTRY);
                }
            }
        }
        Ok(total)
    }

    pub(super) fn is_hot_evict_eligible(
        &self,
        key: FlowSessionKey,
        cool_before: i64,
        stale_cutoff: i64,
    ) -> bool {
        let Some(session) = self.sessions.get(&key) else {
            return false;
        };
        // Ended sessions cool with the attribution window; an open session is
        // only eligible once it is stale. Both must already be archived.
        if !Self::session_cold_ready(session, cool_before, stale_cutoff, i64::MIN) {
            return false;
        }
        if session
            .recent_evidence_at_ms
            .is_some_and(|at| at >= cool_before)
        {
            return false;
        }
        if session
            .contributions
            .0
            .values()
            .any(|value| value.total.max_event_at_ms >= cool_before)
        {
            return false;
        }
        if session
            .policy_lifecycle_key()
            .is_some_and(|pk| self.sessions_by_policy_flow.get(&pk) == Some(&key))
        {
            return false;
        }
        true
    }

    pub(super) fn cool_cutoff_from_latest(&self) -> Option<i64> {
        self.sessions
            .values()
            .map(|session| session.fact.last_seen_at_ms)
            .max()
            .and_then(|ts| i64::try_from(ts).ok())
            .map(|ts| ts.saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS))
    }

    pub(super) fn projected_hot_contribution_bytes(
        &self,
        ingest: &DurabilityPipeline,
        batch_entries: &HashSet<(FlowSessionKey, i64)>,
    ) -> u64 {
        let resident = self.hot_contributions_total;
        let added = batch_entries
            .iter()
            .filter(|(key, minute)| {
                let Some(session) = self.sessions.get(key) else {
                    return true;
                };
                let Some(remote_ip_id) = ingest.dictionary_id(RemoteIp, &key.remote_ip.to_string())
                else {
                    return true;
                };
                let key = ContributionKey::for_session(session, *minute, RemoteIpId(remote_ip_id));
                !session.contributions.0.contains_key(&key)
            })
            .count() as u64;
        resident
            .saturating_add(added)
            .saturating_mul(HOT_CONTRIB_BYTES_PER_ENTRY)
    }

    /// Bound resident contribution detail when the hot contribution budget is
    /// exceeded before the cooling window allows archiving. Oldest entries are
    /// removed first, the affected sessions record `dropped_contributions`, and
    /// the already applied traffic facts and insights remain unchanged. Drops
    /// to a low watermark so repeated batches do not rescan the whole map.
    pub(super) fn trim_hot_contributions(&mut self, hot_limit: u64) -> u64 {
        let max_entries = hot_limit / HOT_CONTRIB_BYTES_PER_ENTRY;
        if self.hot_contributions_total <= max_entries {
            return 0;
        }
        let before = self.hot_contributions_total;
        let target = max_entries.saturating_sub(max_entries / 4);
        let to_drop = before.saturating_sub(target);
        if to_drop == 0 {
            return 0;
        }
        let mut minute_counts = BTreeMap::<i64, u64>::new();
        for session in self.sessions.values() {
            for key in session.contributions.0.keys() {
                *minute_counts.entry(key.minute_start_ms).or_default() += 1;
            }
        }
        let mut remaining = to_drop;
        let mut cutoff_minute = None;
        for (minute, count) in minute_counts {
            if remaining > count {
                remaining -= count;
            } else {
                cutoff_minute = Some(minute);
                break;
            }
        }
        let Some(cutoff_minute) = cutoff_minute else {
            return 0;
        };
        let mut dropped = 0u64;
        for session in self.sessions.values_mut() {
            let before_len = session.contributions.0.len();
            if before_len == 0 {
                continue;
            }
            session
                .contributions
                .0
                .retain(|key, _| key.minute_start_ms >= cutoff_minute);
            let removed = (before_len - session.contributions.0.len()) as u64;
            if removed > 0 {
                session.dropped_contributions =
                    session.dropped_contributions.saturating_add(removed);
                dropped = dropped.saturating_add(removed);
            }
        }
        if remaining > 0 {
            let mut candidates: Vec<_> = self
                .sessions
                .iter()
                .filter(|(_, session)| {
                    session
                        .contributions
                        .0
                        .keys()
                        .next()
                        .is_some_and(|key| key.minute_start_ms == cutoff_minute)
                })
                .map(|(key, _)| (hot_contrib_trim_order(key), *key))
                .collect();
            candidates.sort_unstable_by_key(|(order, _)| *order);
            for (_, session_key) in candidates {
                if remaining == 0 {
                    break;
                }
                let Some(session) = self.sessions.get_mut(&session_key) else {
                    continue;
                };
                let before_len = session.contributions.0.len();
                let mut removed = 0u64;
                session.contributions.0.retain(|key, _| {
                    if remaining > 0 && key.minute_start_ms == cutoff_minute {
                        remaining -= 1;
                        removed += 1;
                        false
                    } else {
                        true
                    }
                });
                debug_assert_eq!(removed as usize, before_len - session.contributions.0.len());
                if removed > 0 {
                    session.dropped_contributions =
                        session.dropped_contributions.saturating_add(removed);
                    dropped = dropped.saturating_add(removed);
                }
            }
        }
        self.hot_contributions_total = self.hot_contributions_total.saturating_sub(dropped);
        self.hot_sessions_bytes_total = self
            .hot_sessions_bytes_total
            .saturating_sub(dropped.saturating_mul(HOT_CONTRIB_BYTES_PER_ENTRY));
        if dropped > 0 {
            tracing::warn!(
                hot_limit,
                limit_entries = max_entries,
                before_entries = before,
                target_entries = target,
                dropped_entries = dropped,
                remaining_entries = self.hot_contributions_total,
                "hot contribution budget exceeded; dropped oldest contribution detail"
            );
        }
        dropped
    }

    pub(super) fn has_coolable_contributions(&self, day_from: i64, cool_before_ms: i64) -> bool {
        self.sessions.values().any(|session| {
            session.contributions.0.iter().any(|(key, value)| {
                key.minute_start_ms >= day_from && value.total.max_event_at_ms < cool_before_ms
            })
        })
    }

    pub(super) fn collect_coolable_contributions(
        &self,
        ingest: &DurabilityPipeline,
        day_from: i64,
        cool_before_ms: i64,
    ) -> io::Result<Vec<ColdContribRow>> {
        let mut rows = Vec::new();
        for session in self.sessions.values() {
            let session_id = session.session_id(ingest)?;
            let session_key_hash = xxh3_64(session_id.as_bytes());
            for (key, value) in &session.contributions.0 {
                if key.minute_start_ms < day_from || value.total.max_event_at_ms >= cool_before_ms {
                    continue;
                }
                let (tally, tracked) = match value.insight {
                    TrackedInsight::All => (value.total, true),
                    TrackedInsight::None => (value.total, false),
                    TrackedInsight::Partial(ref tracked) => {
                        rows.push(contribution_to_cold_row(
                            &session_id,
                            session_key_hash,
                            *key,
                            **tracked,
                            true,
                            1,
                        )?);
                        let subtract = |total: u64, tracked: u64| {
                            total
                                .checked_sub(tracked)
                                .ok_or_else(|| invalid("tracked contribution exceeds total"))
                        };
                        let total = value.total;
                        (
                            ContributionTally {
                                upload_bytes: subtract(total.upload_bytes, tracked.upload_bytes)?,
                                download_bytes: subtract(
                                    total.download_bytes,
                                    tracked.download_bytes,
                                )?,
                                packets: subtract(total.packets, tracked.packets)?,
                                flow_count: subtract(total.flow_count, tracked.flow_count)?,
                                event_count: subtract(total.event_count, tracked.event_count)?,
                                ..total
                            },
                            false,
                        )
                    }
                };
                rows.push(contribution_to_cold_row(
                    &session_id,
                    session_key_hash,
                    *key,
                    tally,
                    tracked,
                    1,
                )?);
            }
        }
        Ok(rows)
    }

    pub(super) fn prune_contributions(&mut self, day_from: i64, cool_before_ms: Option<i64>) {
        for session in self.sessions.values_mut() {
            session.contributions.0.retain(|key, value| {
                key.minute_start_ms >= day_from
                    && cool_before_ms.is_none_or(|cutoff| value.total.max_event_at_ms >= cutoff)
            });
        }
        self.recompute_hot_totals();
    }

    pub(super) fn restore(
        ingest: &DurabilityPipeline,
        generation: u64,
        state: ArchiveState,
        contribution_limit: NonZeroUsize,
    ) -> io::Result<Self> {
        let dir = ingest.directory();
        let reader: Box<dyn io::Read> = Box::new(BufReader::new(zstd::stream::read::Decoder::new(
            File::open(dir.join(format!("projection-{generation}.json.zst")))?,
        )?));
        let mut de = serde_json::Deserializer::from_reader(reader);
        let projection = de
            .deserialize_seq(ProjectionRestoreVisitor {
                ingest,
                generation,
                state,
                contribution_limit,
            })
            .map_err(|error| invalid(&error.to_string()))?;
        de.end().map_err(|error| invalid(&error.to_string()))?;
        Ok(projection)
    }

    pub(super) fn restore_cold_app_clients(
        &mut self,
        ingest: &DurabilityPipeline,
        archive: Option<&SessionArchive>,
    ) -> io::Result<()> {
        let needs_class_backfill = !self.summaries.app_classification.authority_backfilled;
        let snapshot = archive
            .map(SessionArchive::pin_for_query)
            .transpose()?
            .flatten();
        let retained_from = snapshot.as_ref().map_or(0, |snapshot| {
            snapshot.manifest.state.sessions_retained_from_ms
        });
        if let Some(snapshot) = snapshot.as_ref() {
            self.has_archived_sessions = snapshot.manifest.total_rows > 0;
        }
        if !needs_class_backfill {
            return Ok(());
        }
        self.summaries.app_classification.entries.clear();
        self.summaries.app_classification.order.clear();
        self.summaries.app_classification.invalidated.clear();
        for session in self.sessions.values() {
            if !session.has_traffic()
                || last_seen_sort_value(session.fact.last_seen_at_ms) < retained_from
            {
                continue;
            }
            self.summaries.app_classification.observe_fact(
                ingest,
                &session.fact,
                &session.attribution,
            );
        }
        let Some((archive, snapshot)) = archive.zip(snapshot) else {
            self.summaries.app_classification.authority_backfilled = true;
            return Ok(());
        };
        let manifest = &snapshot.manifest;
        self.has_archived_sessions = manifest.total_rows > 0;
        let hot_ids: HashSet<_> = self
            .sessions
            .values()
            .filter_map(|session| session.cursor_id.as_deref())
            .collect();
        for part in &manifest.entries {
            if part.time_bounds().1 < retained_from {
                continue;
            }
            for row in archive.read_part_all(part)? {
                if row.last_seen_at_ms < retained_from
                    || !visible_cold_session_row(
                        &row,
                        part.seq,
                        &hot_ids,
                        &manifest.superseded_sessions,
                    )
                {
                    continue;
                }
                let key = LatestAppClassification::cold_key(ingest, &row);
                self.summaries.app_classification.observe_cold(key, &row)?;
            }
        }
        self.summaries.app_classification.authority_backfilled = true;
        Ok(())
    }

    pub(super) fn refresh_app_classification(
        &mut self,
        ingest: &DurabilityPipeline,
        archive: Option<&SessionArchive>,
    ) -> io::Result<()> {
        let summary = &mut self.summaries.app_classification;
        if summary.invalidated.is_empty() {
            return Ok(());
        }
        let snapshot = archive
            .map(SessionArchive::pin_for_query)
            .transpose()?
            .flatten();
        let retained_from = snapshot.as_ref().map_or(0, |snapshot| {
            snapshot.manifest.state.sessions_retained_from_ms
        });
        let mut replacements = LatestAppClassification::default();
        for session in self
            .sessions
            .values()
            .filter(|session| session.has_traffic())
        {
            let fact = &session.fact;
            let key = LatestAppClassification::key_for_ids(
                ingest,
                fact.application_id,
                fact.protocol_id,
                fact.category_id,
            );
            if last_seen_sort_value(fact.last_seen_at_ms) >= retained_from
                && summary.invalidated.contains(&key)
            {
                replacements.observe(
                    key,
                    fact.last_seen_at_ms,
                    fact.revision,
                    session.attribution.confidence.to_bits(),
                    &session.attribution.reason,
                );
            }
        }
        if let Some((archive, snapshot)) = archive.zip(snapshot) {
            let manifest = &snapshot.manifest;
            let hot_ids = self
                .sessions
                .values()
                .filter_map(|session| session.cursor_id.as_deref())
                .collect();
            let mut parts: Vec<_> = manifest
                .entries
                .iter()
                .filter(|part| part.time_bounds().1 >= retained_from)
                .collect();
            parts.sort_unstable_by_key(|part| std::cmp::Reverse(part.time_bounds().1));
            for part in parts {
                let latest = part.time_bounds().1;
                if !summary.invalidated.iter().any(|key| {
                    replacements
                        .entries
                        .get(key)
                        .is_none_or(|entry| last_seen_sort_value(entry.last_seen_at_ms) <= latest)
                        && part
                            .dict_refs
                            .as_ref()
                            .is_none_or(|refs| key.may_match_part(refs))
                }) {
                    continue;
                }
                for row in archive.read_part_all(part)? {
                    if row.last_seen_at_ms >= retained_from
                        && visible_cold_session_row(
                            &row,
                            part.seq,
                            &hot_ids,
                            &manifest.superseded_sessions,
                        )
                    {
                        let key = LatestAppClassification::cold_key(ingest, &row);
                        if summary.invalidated.contains(&key) {
                            replacements.observe_cold(key, &row)?;
                        }
                    }
                }
            }
        }
        for key in summary.invalidated.drain() {
            if let Some(entry) = summary.entries.remove(&key) {
                summary.order.remove(&(entry.last_seen_at_ms, key));
            }
        }
        for (key, entry) in replacements.entries {
            summary.observe(
                key,
                entry.last_seen_at_ms,
                entry.revision,
                entry.confidence_bits,
                &entry.reason,
            );
        }
        Ok(())
    }

    pub(super) fn cached_app_client_entry(session: &Session) -> Option<CachedAppClient> {
        if !session.has_traffic() || session.fact.device_id == DeviceId::UNIDENTIFIED {
            return None;
        }
        let id = session.cursor_id.as_deref()?;
        Some(CachedAppClient {
            observation: SessionSummaryState::from_fact(&session.fact).into(),
            id_hash: crate::cold::xxh3::xxh3_64(id.as_bytes()),
        })
    }

    pub(super) fn evict_hot_session_to_cold(&mut self, key: FlowSessionKey) -> bool {
        if let Some(session) = self.sessions.get(&key) {
            self.summaries.record_cold_device_summary(session);
        }
        self.remove_session(key).is_some()
    }

    /// Remove a session together with every derived index entry.
    pub(super) fn remove_session(&mut self, key: FlowSessionKey) -> Option<Session> {
        let session = self.sessions.remove(&key)?;
        self.hot_sessions_bytes_total = self
            .hot_sessions_bytes_total
            .saturating_sub(session_estimated_bytes(&session));
        self.hot_contributions_total = self
            .hot_contributions_total
            .saturating_sub(session.contributions.0.len() as u64);
        if session.cursor_id.is_some() {
            self.sessions_by_last_seen.remove(&session.last_seen_key());
        }
        self.summaries
            .app_clients
            .remove_hot(SessionSummaryState::from_fact(&session.fact).into());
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
        Some(session)
    }

    /// Delete legacy ghost sessions that never carried traffic and hold no
    /// retained evidence. This must run only after the journal tail has been
    /// fully replayed: `Event::Evidence` resolves its target session during
    /// replay and would fail if the ghost were removed first.
    pub(super) fn prune_zero_traffic_ghosts(&mut self) -> usize {
        let ghosts: Vec<FlowSessionKey> = self
            .sessions
            .iter()
            .filter(|(_, session)| !session.has_traffic() && session.contributions.0.is_empty())
            .map(|(key, _)| *key)
            .collect();
        let removed = ghosts.len();
        for key in ghosts {
            self.remove_session(key);
        }
        removed
    }

    pub(super) fn prune_summaries_before(&mut self, ingest: &DurabilityPipeline, cutoff_ms: u64) {
        self.summaries.app_org.prune_before(cutoff_ms);
        self.summaries.app_classification.prune_before(cutoff_ms);
        self.summaries.dest_meta.prune_before(cutoff_ms);
        self.summaries.org_stats.prune_before(cutoff_ms);
        self.summaries.proto_stats.prune_before(cutoff_ms);
        self.summaries.device_last_traffic.prune_before(cutoff_ms);
        for session in self.sessions.values() {
            if !session.has_traffic() || session.fact.last_seen_at_ms >= cutoff_ms {
                continue;
            }
            let fact = &session.fact;
            self.summaries.app_org.observe(
                ingest,
                fact.application_id,
                fact.organization_id,
                fact.last_seen_at_ms,
            );
            self.summaries
                .app_classification
                .observe_fact(ingest, fact, &session.attribution);
            let had_ip = self
                .summaries
                .dest_meta
                .entries
                .contains_key(&fact.key.remote_ip);
            self.summaries.dest_meta.observe_fact(ingest, fact, !had_ip);
            let org_gid = SessionSummaries::normalize_org(ingest, fact.organization_id);
            if !self.summaries.org_stats.entries.contains_key(&org_gid) {
                self.summaries
                    .org_stats
                    .add_session(org_gid, fact.device_id, fact.last_seen_at_ms);
            }
            let proto_gid = SessionSummaries::normalize_proto(ingest, fact.protocol_id);
            if !self.summaries.proto_stats.entries.contains_key(&proto_gid) {
                self.summaries.proto_stats.add_session(
                    proto_gid,
                    fact.device_id,
                    fact.last_seen_at_ms,
                );
            }
        }
    }

    /// A session row is safe to archive once it can no longer take new
    /// contributions and it is still inside the session retention window.
    ///
    /// Ended sessions cool down with the attribution window. Open sessions need
    /// the longer stale grace so that a short idle gap does not split one
    /// connection into repeated archive/recall cycles.
    pub(super) fn session_cold_ready(
        session: &Session,
        cool_before: i64,
        stale_cutoff: i64,
        retained_from: i64,
    ) -> bool {
        if session.cursor_id.is_none() {
            return false;
        }
        let last_seen = last_seen_sort_value(session.fact.last_seen_at_ms);
        if last_seen < retained_from {
            return false;
        }
        if session.fact.ended_at_ms.is_some() {
            last_seen < cool_before
        } else {
            last_seen < stale_cutoff
        }
    }

    pub(super) fn sessions_to_evict(
        &self,
        now: u64,
        days: u32,
        retained_from: i64,
    ) -> HashSet<FlowSessionKey> {
        let correction_cutoff = now.saturating_sub(crate::aggregate::ATTRIBUTION_WINDOW_MS as u64);
        let stale_cutoff = now.saturating_sub(self.stale_open_grace_ms);
        let recent_evidence = |session: &Session| {
            session
                .recent_evidence_at_ms
                .is_some_and(|at| at >= correction_cutoff as i64)
                || session
                    .contributions
                    .0
                    .values()
                    .any(|value| value.total.max_event_at_ms >= correction_cutoff as i64)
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
        for (key, session) in &self.sessions {
            if session.fact.ended_at_ms.is_none()
                && session.fact.last_seen_at_ms < stale_cutoff
                && session.fact.last_seen_at_ms < correction_cutoff
                && !recent_evidence(session)
            {
                doomed.insert(*key);
            }
        }
        let remaining = self.sessions.len().saturating_sub(doomed.len());
        if remaining > self.max_sessions {
            // Only cold-ready sessions may be trimmed here: an active session
            // that cannot be archived must not be dropped to satisfy a count.
            let mut candidates: Vec<(bool, u64, FlowSessionKey)> = self
                .sessions
                .iter()
                .filter(|(key, session)| {
                    !doomed.contains(key)
                        && !recent_evidence(session)
                        && Self::session_cold_ready(
                            session,
                            correction_cutoff as i64,
                            stale_cutoff as i64,
                            retained_from,
                        )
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
        doomed
    }

    pub(super) fn evict_sessions(
        &mut self,
        ingest: &DurabilityPipeline,
        doomed: HashSet<FlowSessionKey>,
        archived_to_cold: &HashSet<FlowSessionKey>,
        retention_cutoff: Option<i64>,
        mut backup: Option<&mut RetentionProjectionBackup>,
    ) -> EvictionOutcome {
        let mut outcome = EvictionOutcome {
            app_clients: Vec::new(),
            retained_unarchived: 0,
            detail_dropped: 0,
            dropped_bytes: 0,
            dropped_first_ms: i64::MAX,
            dropped_last_ms: i64::MIN,
        };
        for key in doomed {
            if archived_to_cold.contains(&key) {
                if let Some(session) = self.sessions.get(&key)
                    && let Some(entry) = Self::cached_app_client_entry(session)
                {
                    outcome.app_clients.push(entry);
                }
                self.evict_hot_session_to_cold(key);
                continue;
            }
            let expired = self.sessions.get(&key).is_some_and(|session| {
                retention_cutoff.is_some_and(|cutoff| {
                    let seen = session.fact.ended_at_ms.map_or_else(
                        || session.fact.last_seen_at_ms,
                        |end| end.max(session.fact.last_seen_at_ms),
                    );
                    i64::try_from(seen).unwrap_or(i64::MAX) < cutoff
                })
            });
            let Some(session) = self.sessions.get(&key) else {
                continue;
            };
            if session.has_traffic() && !expired {
                // Never drop detail whose cold row is not durable yet. The
                // caller retries on the next maintenance tick.
                outcome.retained_unarchived += 1;
                continue;
            }
            let has_traffic = session.has_traffic();
            let Some(session) = self.remove_session(key) else {
                continue;
            };
            if has_traffic {
                self.summaries.on_removed_non_cold_session(
                    ingest,
                    &self.sessions,
                    &self.sessions_by_remote_ip,
                    self.has_archived_sessions,
                    &session.fact,
                    &session.attribution,
                );
            }
            if let Some(backup) = &mut backup {
                backup.sessions.push(session);
            }
        }
        outcome
    }

    /// Compute the degraded-ceiling drop set without mutating the projection.
    ///
    /// Degraded mode: a persistent archive failure must not disable the memory
    /// ceiling forever. Only sessions already past the archive boundary may be
    /// dropped as a last resort. Active sessions stay resident; their memory is
    /// bounded by the hot byte budget and ingest backpressure.
    pub(super) fn plan_degraded_drops(
        &self,
        retention_cutoff: Option<i64>,
        cold_ready: (i64, i64, i64),
        hard_ceiling: usize,
    ) -> Option<DegradedDropPlan> {
        if self.sessions.len() <= hard_ceiling {
            return None;
        }
        let (cool_before, stale_cutoff, retained_from) = cold_ready;
        let expired = |session: &Session| {
            retention_cutoff.is_some_and(|cutoff| {
                let seen = session.fact.ended_at_ms.map_or_else(
                    || session.fact.last_seen_at_ms,
                    |end| end.max(session.fact.last_seen_at_ms),
                );
                i64::try_from(seen).unwrap_or(i64::MAX) < cutoff
            })
        };
        let mut oldest: Vec<(u64, std::net::IpAddr, u16, u16, u64, FlowSessionKey)> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.has_traffic())
            .filter(|(_, session)| {
                expired(session)
                    || Projection::session_cold_ready(
                        session,
                        cool_before,
                        stale_cutoff,
                        retained_from,
                    )
            })
            .map(|(key, session)| {
                (
                    session.fact.last_seen_at_ms,
                    key.remote_ip,
                    key.client_port,
                    key.remote_port,
                    key.started_at_ms,
                    *key,
                )
            })
            .collect();
        oldest.sort_unstable_by_key(|(seen, ip, cport, rport, started, _)| {
            (*seen, *ip, *cport, *rport, *started)
        });
        let excess = self.sessions.len() - hard_ceiling;
        let mut plan = DegradedDropPlan {
            keys: Vec::new(),
            delta: DetailLossDelta {
                rows: 0,
                bytes: 0,
                first_ms: i64::MAX,
                last_ms: i64::MIN,
            },
        };
        for (_, _, _, _, _, key) in oldest.into_iter().take(excess) {
            let Some(session) = self.sessions.get(&key) else {
                continue;
            };
            plan.keys.push(key);
            plan.delta.rows = plan.delta.rows.saturating_add(1);
            plan.delta.bytes = plan
                .delta
                .bytes
                .saturating_add(session.fact.upload_bytes + session.fact.download_bytes);
            let started = i64::try_from(session.fact.key.started_at_ms).unwrap_or(i64::MAX);
            let last = i64::try_from(session.fact.last_seen_at_ms).unwrap_or(i64::MIN);
            plan.delta.first_ms = plan.delta.first_ms.min(started);
            plan.delta.last_ms = plan.delta.last_ms.max(last);
        }
        (!plan.keys.is_empty()).then_some(plan)
    }

    /// Remove the planned degraded drops. The caller has already durably
    /// recorded the loss intent. These sessions are deliberately not added to
    /// the rollback backup: the drop is the intended outcome, and a pre-commit
    /// failure leaves the (dirty) marker unconfirmed rather than resurrecting
    /// detail the marker already describes.
    pub(super) fn apply_degraded_drops(
        &mut self,
        ingest: &DurabilityPipeline,
        plan: &DegradedDropPlan,
    ) {
        for key in &plan.keys {
            let Some(session) = self.remove_session(*key) else {
                continue;
            };
            self.summaries.on_removed_non_cold_session(
                ingest,
                &self.sessions,
                &self.sessions_by_remote_ip,
                self.has_archived_sessions,
                &session.fact,
                &session.attribution,
            );
        }
    }

    pub(super) fn apply(
        &mut self,
        ingest: &DurabilityPipeline,
        event: Event,
        ts_ms: i64,
        archive: Option<&ArchiveRead<'_>>,
        contrib_archive: Option<&ContribArchive>,
        baselines: &mut SessionBaselines<'_>,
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
                    let (target, recalled_for_traffic) = if self.sessions.contains_key(&key) {
                        (Some(key), false)
                    } else if delta_has_traffic {
                        if let Some(session) = baselines.take(ingest, &gateway, key)? {
                            self.restore_cold_session(session);
                            (Some(key), true)
                        } else {
                            (Some(key), false)
                        }
                    } else {
                        (
                            self.match_lifecycle_target(
                                ingest, baselines, &gateway, boot_id, &flow, &key,
                            )?,
                            false,
                        )
                    };
                    let Some(key) = target else { continue };
                    let device_id = device_value(&gateway, &flow.mac)
                        .and_then(|value| ingest.dictionary_id(Device, &value))
                        .map(DeviceId)
                        .filter(|device| self.devices.contains(device))
                        .unwrap_or(DeviceId::UNIDENTIFIED);
                    let event_at_ms = flow.event_at_ms(sent_at_ms)?;
                    let prev_summary =
                        self.sessions
                            .get(&key)
                            .filter(|s| s.has_traffic())
                            .map(|s| {
                                (
                                    SessionSummaryState::from_fact(&s.fact),
                                    s.fact.category_id,
                                    s.attribution.confidence.to_bits(),
                                    s.attribution.reason.clone(),
                                )
                            });
                    let prev_session_bytes =
                        self.sessions.get(&key).map_or(0, session_estimated_bytes);
                    let prev_session_contribs = self
                        .sessions
                        .get(&key)
                        .map_or(0, |s| s.contributions.0.len() as u64);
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
                    let target_device_id = (delta_has_traffic
                        && device_id != DeviceId::UNIDENTIFIED)
                        .then_some(device_id);
                    let new_scope = FlowScope::try_from(flow.scope).map_err(invalid)?;
                    let target_scope = (new_scope != FlowScope::Unspecified).then_some(new_scope);
                    let policy_flow = if flow.policy_flow_id.is_empty() {
                        None
                    } else {
                        Some(PolicyFlowRef {
                            boot_id,
                            flow_id: PolicyFlowId(id(ingest, PolicyFlow, &flow.policy_flow_id)?),
                        })
                    };
                    let lifecycle = FlowLifecycle::try_from(flow.lifecycle).map_err(invalid)?;
                    session.merge(
                        ingest,
                        &flow.attribution,
                        recalled_for_traffic,
                        target_device_id,
                        target_scope,
                        ts_ms,
                        &mut self.traffic,
                        &mut self.insights,
                        archive,
                        contrib_archive,
                    )?;
                    session.fact.policy_flow = policy_flow.or(session.fact.policy_flow);
                    session.path_type = flow.path_type;
                    session.nat = flow.nat;
                    session.source_segment.clone_from(&flow.source_segment);
                    session
                        .destination_segment
                        .clone_from(&flow.destination_segment);
                    session.fact.revision += 1;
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
                    if delta_has_traffic {
                        let previous = session.fact.last_seen_at_ms;
                        if let Some(insight_key) =
                            session.add(ingest, &flow, event_at_ms, &mut self.traffic, archive)?
                        {
                            match self.insights.record(
                                insight_key,
                                InsightDelta {
                                    upload: i64::try_from(flow.upload_bytes).map_err(invalid)?,
                                    download: i64::try_from(flow.download_bytes)
                                        .map_err(invalid)?,
                                    packets: i64::try_from(flow.packets).map_err(invalid)?,
                                    flows: 1,
                                },
                                event_at_ms,
                            ) {
                                Ok(_) | Err(crate::insight_minutes::InsightError::TooOld) => {}
                                Err(error) => return Err(invalid(format!("{error:?}"))),
                            }
                        }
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
                    if let Some(updated_session) = self.sessions.get(&key) {
                        let new_session_bytes = session_estimated_bytes(updated_session);
                        let new_session_contribs = updated_session.contributions.0.len() as u64;
                        self.hot_sessions_bytes_total = self
                            .hot_sessions_bytes_total
                            .saturating_sub(prev_session_bytes)
                            .saturating_add(new_session_bytes);
                        self.hot_contributions_total = self
                            .hot_contributions_total
                            .saturating_sub(prev_session_contribs)
                            .saturating_add(new_session_contribs);
                    }
                    if let Some(updated_session) = self.sessions.get(&key)
                        && updated_session.has_traffic()
                    {
                        match prev_summary {
                            Some((old, old_cat, old_conf_bits, old_reason)) => {
                                self.summaries.on_updated_session(
                                    ingest,
                                    &self.sessions,
                                    &self.sessions_by_remote_ip,
                                    self.has_archived_sessions,
                                    old,
                                    old_cat,
                                    old_conf_bits,
                                    &old_reason,
                                    &updated_session.fact,
                                    &updated_session.attribution,
                                )
                            }
                            None => self.summaries.on_new_session(
                                ingest,
                                &updated_session.fact,
                                &updated_session.attribution,
                            ),
                        }
                    }
                }
            }
            Event::Evidence { gateway, flow } => {
                let (key, recalled) = self
                    .evidence_target(ingest, baselines, &gateway, &flow)?
                    .ok_or_else(|| invalid("committed evidence has no matching session"))?;
                if let Some(session) = recalled {
                    self.restore_cold_session(session);
                }
                let prev_summary = self
                    .sessions
                    .get(&key)
                    .filter(|s| s.has_traffic())
                    .map(|s| {
                        (
                            SessionSummaryState::from_fact(&s.fact),
                            s.fact.category_id,
                            s.attribution.confidence.to_bits(),
                            s.attribution.reason.clone(),
                        )
                    });
                let session = self.sessions.get_mut(&key).expect("matched session");
                let prev_session_bytes = session_estimated_bytes(session);
                let prev_session_contribs = session.contributions.0.len() as u64;
                session.merge(
                    ingest,
                    &flow.attribution,
                    false,
                    None,
                    None,
                    ts_ms,
                    &mut self.traffic,
                    &mut self.insights,
                    archive,
                    contrib_archive,
                )?;
                session.recent_evidence_at_ms = session.recent_evidence_at_ms.max(Some(ts_ms));
                session.fact.revision += 1;
                let new_session_bytes = session_estimated_bytes(session);
                let new_session_contribs = session.contributions.0.len() as u64;
                self.hot_sessions_bytes_total = self
                    .hot_sessions_bytes_total
                    .saturating_sub(prev_session_bytes)
                    .saturating_add(new_session_bytes);
                self.hot_contributions_total = self
                    .hot_contributions_total
                    .saturating_sub(prev_session_contribs)
                    .saturating_add(new_session_contribs);
                self.evidence_count += 1;
                if let Some((old, old_cat, old_conf_bits, old_reason)) = prev_summary
                    && let Some(updated_session) = self.sessions.get(&key)
                {
                    self.summaries.on_updated_session(
                        ingest,
                        &self.sessions,
                        &self.sessions_by_remote_ip,
                        self.has_archived_sessions,
                        old,
                        old_cat,
                        old_conf_bits,
                        &old_reason,
                        &updated_session.fact,
                        &updated_session.attribution,
                    );
                }
            }
        }
        Ok(())
    }

    /// Resolve a zero-traffic lifecycle event to an existing session.
    ///
    /// The caller checks the exact hot key first. End events can also name an
    /// exact cold lifetime. Remaining matches use the active policy-flow index
    /// or the legacy tuple when exactly one active session shares it.
    pub(super) fn match_lifecycle_target(
        &mut self,
        ingest: &DurabilityPipeline,
        baselines: &mut SessionBaselines<'_>,
        gateway: &str,
        boot_id: BootId,
        flow: &Flow,
        key: &FlowSessionKey,
    ) -> io::Result<Option<FlowSessionKey>> {
        if flow.is_zero_traffic_end()
            && let Some(session) = baselines.take(ingest, gateway, *key)?
        {
            self.restore_cold_session(session);
            return Ok(Some(*key));
        }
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

    pub(super) fn evidence_target(
        &self,
        ingest: &DurabilityPipeline,
        baselines: &mut SessionBaselines<'_>,
        gateway: &str,
        flow: &Flow,
    ) -> io::Result<Option<(FlowSessionKey, Option<Session>)>> {
        let Some(gateway_id) = ingest.dictionary_id(Gateway, gateway) else {
            return Ok(None);
        };
        let key = flow.key(GatewayId(gateway_id), flow.started_at_ms)?;
        let matches = |session: &Session| {
            flow.policy_flow_id.is_empty()
                || session.fact.policy_flow.is_none_or(|policy| {
                    Some(policy.flow_id.0) == ingest.dictionary_id(PolicyFlow, &flow.policy_flow_id)
                })
        };
        if let Some(session) = self.sessions.get(&key) {
            return Ok(matches(session).then_some((key, None)));
        }
        Ok(baselines
            .take(ingest, gateway, key)?
            .filter(matches)
            .map(|session| (key, Some(session))))
    }

    pub(super) fn restore_cold_session(&mut self, session: Session) {
        let key = session.fact.key;
        self.sessions_by_last_seen
            .insert(session.last_seen_key(), key);
        self.sessions_by_remote_ip
            .entry(key.remote_ip)
            .or_default()
            .push(key);
        if session.fact.ended_at_ms.is_none()
            && let Some(policy_key) = session.policy_lifecycle_key()
        {
            self.sessions_by_policy_flow.insert(policy_key, key);
        }
        self.summaries
            .app_clients
            .add_hot(SessionSummaryState::from_fact(&session.fact).into());
        self.hot_sessions_bytes_total = self
            .hot_sessions_bytes_total
            .saturating_add(session_estimated_bytes(&session));
        self.hot_contributions_total = self
            .hot_contributions_total
            .saturating_add(session.contributions.0.len() as u64);
        self.sessions.insert(key, session);
        self.has_archived_sessions = true;
        self.uncheckpointed_session_recalls = true;
    }
}

pub(super) struct ProjectionRestoreVisitor<'a> {
    pub(super) ingest: &'a DurabilityPipeline,
    pub(super) generation: u64,
    pub(super) state: ArchiveState,
    pub(super) contribution_limit: NonZeroUsize,
}

pub(super) struct SessionsSeed<'a, 'b> {
    pub(super) projection: &'b mut Projection,
    pub(super) ingest: &'a DurabilityPipeline,
}

impl<'de> serde::de::DeserializeSeed<'de> for SessionsSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(SessionsVisitor {
            projection: self.projection,
            ingest: self.ingest,
        })
    }
}

pub(super) struct SessionsVisitor<'a, 'b> {
    pub(super) projection: &'b mut Projection,
    pub(super) ingest: &'a DurabilityPipeline,
}

impl<'de> serde::de::Visitor<'de> for SessionsVisitor<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sessions array")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        use serde::de::Error;
        while let Some(mut session) = seq.next_element::<Session>()? {
            let key = session.fact.key;
            if session.has_traffic() {
                let gateway = self
                    .ingest
                    .resolve(Gateway, key.gateway_id.0)
                    .ok_or_else(|| A::Error::custom("missing session gateway"))?;
                session.cursor_id = Some(session_id_string(&key, gateway).into());
                self.projection
                    .sessions_by_last_seen
                    .insert(session.last_seen_key(), key);
            }
            if session.fact.ended_at_ms.is_none()
                && let Some(policy_key) = session.policy_lifecycle_key()
            {
                self.projection
                    .sessions_by_policy_flow
                    .insert(policy_key, key);
            }
            self.projection
                .sessions_by_remote_ip
                .entry(key.remote_ip)
                .or_default()
                .push(key);
            let est_bytes = session_estimated_bytes(&session);
            let est_contribs = session.contributions.0.len() as u64;
            if self.projection.sessions.insert(key, session).is_some() {
                return Err(A::Error::custom(
                    "duplicate session in projection checkpoint",
                ));
            }
            self.projection.hot_sessions_bytes_total = self
                .projection
                .hot_sessions_bytes_total
                .saturating_add(est_bytes);
            self.projection.hot_contributions_total = self
                .projection
                .hot_contributions_total
                .saturating_add(est_contribs);
        }
        Ok(())
    }
}

pub(super) struct FactsSeed<'a, 'b> {
    pub(super) aggregate: &'b mut HotAggregator,
    pub(super) _marker: std::marker::PhantomData<&'a ()>,
}
impl<'de> serde::de::DeserializeSeed<'de> for FactsSeed<'_, '_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(FactsVisitor {
            aggregate: self.aggregate,
        })
    }
}
pub(super) struct FactsVisitor<'a> {
    pub(super) aggregate: &'a mut HotAggregator,
}
impl<'de> serde::de::Visitor<'de> for FactsVisitor<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("facts array")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        use serde::de::Error;
        while let Some(fact) = seq.next_element::<TrafficFact>()? {
            self.aggregate
                .apply_fact(&fact)
                .map_err(|error| A::Error::custom(aggregate_error(error)))?;
        }
        Ok(())
    }
}

impl<'de> serde::de::Visitor<'de> for ProjectionRestoreVisitor<'_> {
    type Value = Projection;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("projection checkpoint sequence")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Projection, A::Error> {
        use serde::de::Error;
        let version: u32 = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing version"))?;
        let generation: u64 = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing generation"))?;
        let state: ArchiveState = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing state"))?;
        if version != PROJECTION_VERSION {
            return Err(A::Error::custom(format_args!(
                "unsupported projection checkpoint version {version}"
            )));
        }
        if generation != self.generation || state != self.state {
            return Err(A::Error::custom(
                "projection checkpoint does not match its manifest",
            ));
        }
        let devices: HashSet<DeviceId> = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing devices"))?;
        let device_last_traffic_seen: HashMap<DeviceId, u64> = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing device timestamps"))?;
        let mut projection = Projection {
            devices,
            device_last_traffic_seen,
            traffic: TrafficProjection {
                layout: state.layout,
                contribution_limit: self.contribution_limit,
                ..TrafficProjection::default()
            },
            ..Projection::default()
        };
        seq.next_element_seed(SessionsSeed {
            projection: &mut projection,
            ingest: self.ingest,
        })?
        .ok_or_else(|| A::Error::custom("missing sessions"))?;
        projection.evidence_count = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing evidence count"))?;
        projection.traffic.next_correction_id = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing correction id"))?;
        seq.next_element_seed(FactsSeed {
            aggregate: &mut projection.traffic.aggregate,
            _marker: std::marker::PhantomData,
        })?
        .ok_or_else(|| A::Error::custom("missing traffic facts"))?;
        projection.insights = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing insight minutes"))?;
        let mut summaries: SessionSummaries = seq
            .next_element()?
            .ok_or_else(|| A::Error::custom("missing session summaries"))?;
        summaries.rebuild_orders();
        for session in projection
            .sessions
            .values()
            .filter(|session| session.has_traffic())
        {
            summaries
                .app_clients
                .add_hot(SessionSummaryState::from_fact(&session.fact).into());
        }
        projection.summaries = summaries;
        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
            return Err(A::Error::custom("unexpected trailing element"));
        }
        Ok(projection)
    }
}

#[cfg(test)]
mod overlay_tests {
    use super::*;

    fn seeded_base() -> SessionSummaries {
        let mut base = SessionSummaries::default();
        base.device_last_traffic.record(DeviceId(1), 1_000);
        base.device_last_traffic.record(DeviceId(1), 2_000);
        base
    }

    fn overlay_fixture() -> ColdOverlay {
        let mut overlay = ColdOverlay::default();
        overlay
            .devices
            .entry(DeviceId(1))
            .or_default()
            .insert(3_000);
        overlay
            .devices
            .entry(DeviceId(2))
            .or_default()
            .insert(3_500);
        overlay
    }

    #[test]
    fn empty_overlay_serializes_like_plain_summaries() {
        let base = seeded_base();
        let empty = ColdOverlay::default();
        let plain = serde_json::to_vec(&base).unwrap();
        let view = serde_json::to_vec(&SummariesView {
            base: &base,
            overlay: &empty,
        })
        .unwrap();
        assert_eq!(plain, view);
    }

    #[test]
    fn overlay_serialization_matches_applied_clone() {
        let base = seeded_base();
        let overlay = overlay_fixture();

        let mut expected = base.clone();
        for (device, timestamps) in &overlay.devices {
            for ts in timestamps {
                expected.device_last_traffic.record(*device, *ts);
            }
        }

        let bytes = serde_json::to_vec(&SummariesView {
            base: &base,
            overlay: &overlay,
        })
        .unwrap();
        let mut got: SessionSummaries = serde_json::from_slice(&bytes).unwrap();
        got.rebuild_orders();

        assert_eq!(
            got.device_last_traffic.entries,
            expected.device_last_traffic.entries
        );
    }

    #[test]
    fn overlay_handles_absent_base_cold_indexes() {
        let base = SessionSummaries::default();
        let overlay = overlay_fixture();
        let bytes = serde_json::to_vec(&SummariesView {
            base: &base,
            overlay: &overlay,
        })
        .unwrap();
        let mut got: SessionSummaries = serde_json::from_slice(&bytes).unwrap();
        got.rebuild_orders();

        assert!(
            serde_json::to_value(&got)
                .unwrap()
                .get("app_clients")
                .is_none()
        );
        assert_eq!(got.device_last_traffic.entries.len(), 2);
    }
}
