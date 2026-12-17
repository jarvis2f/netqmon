use super::*;

#[derive(Deserialize, Serialize)]
pub(super) struct Session {
    #[serde(skip)]
    pub(super) cursor_id: Option<Arc<str>>,
    pub(super) fact: FlowSessionFact,
    pub(super) attribution: FlowAttribution,
    pub(super) path_type: i32,
    pub(super) nat: i32,
    pub(super) source_segment: String,
    pub(super) destination_segment: String,
    #[serde(default)]
    pub(super) recent_evidence_at_ms: Option<i64>,
    pub(super) contributions: HotContributionMap,
    #[serde(default)]
    pub(super) dropped_contributions: u64,
    #[serde(skip)]
    pub(super) archived_revision: Option<u64>,
    #[serde(skip)]
    pub(super) archive_status_known: bool,
}

pub(super) fn cold_session_row(session: &Session) -> io::Result<ColdSessionRow> {
    let session_id = session
        .cursor_id
        .as_deref()
        .ok_or_else(|| invalid("missing session cursor ID"))?;
    ColdSessionRow::from_record(
        session_id.to_owned(),
        &session.record(),
        0,
        session.dropped_contributions,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct ContributionKey {
    pub(super) minute_start_ms: i64,
    pub(super) gateway_id: GatewayId,
    pub(super) scope: FlowScope,
    pub(super) direction: Direction,
    pub(super) protocol: u8,
    pub(super) ip_version: IpVersion,
    pub(super) device_id: DeviceId,
    pub(super) application_id: ApplicationId,
    pub(super) category_id: CategoryId,
    pub(super) organization_id: OrganizationId,
    pub(super) protocol_id: ProtocolId,
    pub(super) domain_id: DomainId,
    pub(super) remote_ip_id: RemoteIpId,
    pub(super) traffic_role: u8,
    pub(super) transport: u8,
}

impl Ord for ContributionKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn order(key: &ContributionKey) -> impl Ord {
            (
                (key.minute_start_ms, key.scope as i32, key.direction as i32),
                (
                    key.gateway_id,
                    key.protocol,
                    key.ip_version,
                    key.device_id,
                    key.application_id,
                    key.category_id,
                    key.organization_id,
                    key.protocol_id,
                    key.domain_id,
                    key.remote_ip_id,
                    key.traffic_role,
                    key.transport,
                ),
            )
        }
        order(self).cmp(&order(other))
    }
}

impl PartialOrd for ContributionKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl ContributionKey {
    pub(super) fn for_session(
        session: &Session,
        minute_start_ms: i64,
        remote_ip_id: RemoteIpId,
    ) -> Self {
        let fact = &session.fact;
        Self {
            minute_start_ms,
            gateway_id: fact.key.gateway_id,
            scope: fact.scope,
            direction: fact.key.direction,
            protocol: fact.key.protocol,
            ip_version: fact.key.ip_version,
            device_id: fact.device_id,
            application_id: fact.application_id,
            category_id: fact.category_id,
            organization_id: fact.organization_id,
            protocol_id: fact.protocol_id,
            domain_id: fact.domain_id,
            remote_ip_id,
            traffic_role: traffic_role_code(&session.attribution.traffic_role),
            transport: fact.key.protocol,
        }
    }

    pub(super) fn fact(self, total: ContributionTally, tier: Tier, start: i64) -> TrafficFact {
        TrafficFact {
            gateway_id: self.gateway_id,
            scope: self.scope,
            direction: self.direction,
            protocol: self.protocol,
            ip_version: self.ip_version,
            device_id: self.device_id,
            application_id: self.application_id,
            category_id: self.category_id,
            organization_id: self.organization_id,
            protocol_id: self.protocol_id,
            domain_id: self.domain_id,
            remote_ip_id: self.remote_ip_id,
            upload_bytes: total.upload_bytes,
            download_bytes: total.download_bytes,
            packets: total.packets,
            flow_count: total.flow_count,
            bucket_start_ms: start,
            bucket_ms: tier.bucket_ms(),
        }
    }

    pub(super) fn insight_meta(self) -> ContributionMeta {
        ContributionMeta {
            traffic_role: self.traffic_role,
            transport: self.transport,
            ..ContributionMeta::default()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct ContributionTally {
    pub(super) upload_bytes: u64,
    pub(super) download_bytes: u64,
    pub(super) packets: u64,
    pub(super) flow_count: u64,
    pub(super) min_event_at_ms: i64,
    pub(super) max_event_at_ms: i64,
    pub(super) event_count: u64,
}

impl ContributionTally {
    pub(super) fn checked_add(self, other: Self) -> io::Result<Self> {
        let add = |a: u64, b: u64| {
            a.checked_add(b)
                .ok_or_else(|| invalid("session contribution counter overflow"))
        };
        Ok(Self {
            upload_bytes: add(self.upload_bytes, other.upload_bytes)?,
            download_bytes: add(self.download_bytes, other.download_bytes)?,
            packets: add(self.packets, other.packets)?,
            flow_count: add(self.flow_count, other.flow_count)?,
            min_event_at_ms: self.min_event_at_ms.min(other.min_event_at_ms),
            max_event_at_ms: self.max_event_at_ms.max(other.max_event_at_ms),
            event_count: add(self.event_count, other.event_count)?,
        })
    }
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) struct ContributionValue {
    pub(super) total: ContributionTally,
    pub(super) insight: TrackedInsight,
}

#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(super) enum TrackedInsight {
    All,
    None,
    Partial(Box<ContributionTally>),
}

impl ContributionValue {
    pub(super) fn tracked(&self) -> Option<ContributionTally> {
        match &self.insight {
            TrackedInsight::All => Some(self.total),
            TrackedInsight::None => None,
            TrackedInsight::Partial(tally) => Some(**tally),
        }
    }
}

#[derive(Default)]
pub(super) struct HotContributionMap(pub(super) BTreeMap<ContributionKey, ContributionValue>);

impl HotContributionMap {
    pub(super) fn insert(
        &mut self,
        key: ContributionKey,
        value: ContributionValue,
    ) -> io::Result<()> {
        match self.0.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(value);
            }
            Entry::Occupied(mut entry) => {
                let current = entry.get();
                let total = current.total.checked_add(value.total)?;
                let insight = match (&current.insight, &value.insight) {
                    (TrackedInsight::All, TrackedInsight::All) => TrackedInsight::All,
                    _ => match (current.tracked(), value.tracked()) {
                        (None, None) => TrackedInsight::None,
                        (Some(a), Some(b)) => TrackedInsight::Partial(Box::new(a.checked_add(b)?)),
                        (Some(tally), None) | (None, Some(tally)) => {
                            TrackedInsight::Partial(Box::new(tally))
                        }
                    },
                };
                entry.insert(ContributionValue { total, insight });
            }
        }
        Ok(())
    }
}

impl Serialize for HotContributionMap {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(&self.0)
    }
}

impl<'de> Deserialize<'de> for HotContributionMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;
        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = HotContributionMap;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("contribution entries")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error;
                let mut map = BTreeMap::new();
                while let Some((key, value)) =
                    seq.next_element::<(ContributionKey, ContributionValue)>()?
                {
                    let total = value.total;
                    if total.min_event_at_ms < 0
                        || total.min_event_at_ms > total.max_event_at_ms
                        || Tier::Minute.floor(total.min_event_at_ms) != key.minute_start_ms
                        || Tier::Minute.floor(total.max_event_at_ms) != key.minute_start_ms
                    {
                        return Err(A::Error::custom(
                            "invalid contribution timestamps in projection checkpoint",
                        ));
                    }
                    if map.insert(key, value).is_some() {
                        return Err(A::Error::custom(
                            "duplicate contribution key in projection checkpoint",
                        ));
                    }
                }
                Ok(HotContributionMap(map))
            }
        }
        deserializer.deserialize_seq(Entries)
    }
}

impl Session {
    pub(super) fn from_cold_row(
        ingest: &DurabilityPipeline,
        session_id: String,
        key: FlowSessionKey,
        row: ColdSessionRow,
    ) -> io::Result<Self> {
        let dropped_contributions = row.dropped_contributions;
        let record = TrafficEngine::cold_session_to_owned(ingest, row)?;
        if record.fact.key != key {
            return Err(invalid("cold session key disagrees with session ID"));
        }
        Ok(Self {
            cursor_id: Some(session_id.into()),
            archived_revision: Some(record.fact.revision),
            archive_status_known: true,
            fact: record.fact,
            attribution: record.attribution,
            path_type: record.path_type,
            nat: record.nat,
            source_segment: record.source_segment,
            destination_segment: record.destination_segment,
            recent_evidence_at_ms: None,
            contributions: HotContributionMap::default(),
            dropped_contributions,
        })
    }

    pub(super) fn has_traffic(&self) -> bool {
        has_traffic(
            self.fact.upload_bytes,
            self.fact.download_bytes,
            self.fact.packets,
        )
    }

    pub(super) fn coolable(
        &self,
        day_from: i64,
        cutoff: i64,
    ) -> impl Iterator<Item = (&ContributionKey, &ContributionValue)> {
        self.contributions.0.iter().filter(move |(key, value)| {
            key.minute_start_ms >= day_from && value.total.max_event_at_ms < cutoff
        })
    }

    pub(super) fn cold_contrib_possible(&self, observed_at_ms: i64) -> bool {
        if !self.has_traffic() {
            return false;
        }
        self.old_enough_for_cooling(observed_at_ms) || self.hot_coverage() != self.traffic()
    }

    fn old_enough_for_cooling(&self, observed_at_ms: i64) -> bool {
        let first_minute_ms =
            Tier::Minute.floor(i64::try_from(self.fact.key.started_at_ms).unwrap_or(0));
        let cooling_cutoff_ms = observed_at_ms.saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS);
        first_minute_ms < cooling_cutoff_ms
    }

    fn hot_coverage(&self) -> [u64; 3] {
        let mut covered = [0u64; 3];
        for value in self.contributions.0.values() {
            covered[0] = covered[0].saturating_add(value.total.upload_bytes);
            covered[1] = covered[1].saturating_add(value.total.download_bytes);
            covered[2] = covered[2].saturating_add(value.total.packets);
        }
        covered
    }

    pub(super) fn cold_contrib_from_ms(&self, day_from: i64) -> i64 {
        let earliest_ms =
            i64::try_from(self.fact.key.started_at_ms.min(self.fact.last_seen_at_ms)).unwrap_or(0);
        Tier::Minute.floor(earliest_ms).max(day_from)
    }

    pub(super) fn policy_lifecycle_key(&self) -> Option<PolicyLifecycleKey> {
        self.fact.policy_flow.map(|policy| PolicyLifecycleKey {
            gateway_id: self.fact.key.gateway_id,
            boot_id: policy.boot_id,
            flow_id: policy.flow_id,
            direction: self.fact.key.direction,
        })
    }

    pub(super) fn record(&self) -> FlowSessionRecord<'_> {
        FlowSessionRecord {
            fact: &self.fact,
            attribution: &self.attribution,
            path_type: self.path_type,
            nat: self.nat,
            source_segment: &self.source_segment,
            destination_segment: &self.destination_segment,
        }
    }

    pub(super) fn traffic(&self) -> [u64; 3] {
        [
            self.fact.upload_bytes,
            self.fact.download_bytes,
            self.fact.packets,
        ]
    }

    pub(super) fn last_seen_key(&self) -> LastSeenKey {
        (
            last_seen_sort_value(self.fact.last_seen_at_ms),
            self.cursor_id.clone(),
        )
    }

    pub(super) fn new(key: FlowSessionKey) -> Self {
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
            recent_evidence_at_ms: None,
            contributions: HotContributionMap::default(),
            dropped_contributions: 0,
            archived_revision: None,
            archive_status_known: true,
        }
    }

    pub(super) fn session_id(&self, ingest: &DurabilityPipeline) -> io::Result<String> {
        if let Some(id) = self.cursor_id.as_deref() {
            return Ok(id.to_owned());
        }
        let gateway = ingest
            .resolve(Gateway, self.fact.key.gateway_id.0)
            .ok_or_else(|| invalid("missing gateway for session"))?;
        Ok(session_id_string(&self.fact.key, gateway))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn merge(
        &mut self,
        ingest: &DurabilityPipeline,
        incoming: &FlowAttribution,
        prefer_incoming_on_tie: bool,
        target_device_id: Option<DeviceId>,
        target_scope: Option<FlowScope>,
        observed_at_ms: i64,
        traffic: &mut TrafficProjection,
        insights: &mut InsightMinutes,
        archive: Option<&ArchiveRead<'_>>,
        contrib_archive: Option<&ContribArchive>,
    ) -> io::Result<()> {
        // Legacy checkpoints may already have lost contribution detail.
        // Do not move a whole session if its rollups cannot follow.
        if self.dropped_contributions != 0 {
            return Ok(());
        }
        let mut merged_attribution = self.attribution.clone();
        let attribution_changed = if prefer_incoming_on_tie {
            merged_attribution.merge_prefer_incoming(incoming)
        } else {
            merged_attribution.merge(incoming)
        };
        let mut new_device_id = target_device_id
            .filter(|_| self.fact.device_id == DeviceId::UNIDENTIFIED)
            .unwrap_or(self.fact.device_id);
        if let Some(target) = target_device_id
            && self.fact.device_id != DeviceId::UNIDENTIFIED
            && target != self.fact.device_id
        {
            tracing::debug!(
                key = ?self.fact.key,
                current = self.fact.device_id.0,
                evidence = target.0,
                "ignoring conflicting client identity for an already-identified session"
            );
        }
        let new_scope = target_scope.unwrap_or(self.fact.scope);
        let device_changed = self.has_traffic() && new_device_id != self.fact.device_id;
        let scope_changed = self.has_traffic() && new_scope != self.fact.scope;
        if !attribution_changed
            && !device_changed
            && !scope_changed
            && self.fact.application_id.0 != 0
        {
            self.fact.device_id = new_device_id;
            self.fact.scope = new_scope;
            return Ok(());
        }

        let new_app_id =
            ApplicationId(id(ingest, Application, &merged_attribution.application_id)?);
        let new_cat_id = CategoryId(id(ingest, Category, &merged_attribution.category_id)?);
        let new_org_id = OrganizationId(id(
            ingest,
            Organization,
            &merged_attribution.organization_id,
        )?);
        let new_proto_id = ProtocolId(id(ingest, Protocol, &merged_attribution.protocol_id)?);
        let new_domain_id = DomainId(
            merged_attribution
                .domain
                .as_deref()
                .map_or(Ok(0), |domain| id(ingest, Domain, domain))?,
        );
        let new_role = traffic_role_code(&merged_attribution.traffic_role);

        let day_from = traffic.layout.day_from();
        let mut cold_transfers = Vec::new();
        let mut updated_cold_rows: BTreeMap<(ContributionKey, bool), (ContributionTally, u32)> =
            BTreeMap::new();
        let mut loaded_cold = None;
        let mut updated_insights = None;

        // Cold rows only carry a session's older minutes, so they can only
        // need rewriting when a contribution key component changes. Loading
        // them for an unchanged merge opens every contribution part that could
        // hold the session hash, which re-reads the whole cold archive on the
        // per-flow merge path.
        let cold_keys_may_change = attribution_changed || device_changed || scope_changed;
        // Pressure checkpoints may have archived even the current minute.
        // Keep the fast path for new sessions fully covered by hot rows.
        let mut covered = self.hot_coverage();
        let cold_rows_possible =
            covered != self.traffic() || self.old_enough_for_cooling(observed_at_ms);
        if cold_rows_possible
            && cold_keys_may_change
            && let Some(contrib_archive) = contrib_archive
        {
            let session_id = self.session_id(ingest)?;
            let cold_from_ms = self.cold_contrib_from_ms(day_from);
            if let Some(loaded) = contrib_archive.load_session_buckets(&session_id, cold_from_ms)? {
                for row in &loaded.rows {
                    covered[0] = covered[0].saturating_add(row.upload_bytes);
                    covered[1] = covered[1].saturating_add(row.download_bytes);
                    covered[2] = covered[2].saturating_add(row.packets);
                }
                loaded_cold = Some((session_id, loaded));
            }
        }
        if new_device_id != self.fact.device_id
            && (self.dropped_contributions != 0 || covered != self.traffic())
        {
            tracing::debug!(
                key = ?self.fact.key,
                current = self.fact.device_id.0,
                evidence = new_device_id.0,
                "keeping session device unchanged: contributions do not cover all traffic"
            );
            new_device_id = self.fact.device_id;
        }

        let mut deferred_insight_moves: Vec<(InsightKey, InsightKey, ContributionTally)> =
            Vec::new();
        let mut seen_insight_minutes: HashSet<i64> = HashSet::new();
        if let Some((session_id, loaded)) = loaded_cold.take() {
            let mut cold_changed = false;
            for row in &loaded.rows {
                let (old_key, tally, tracked) = cold_row_to_contribution(row)?;
                let updated_key = ContributionKey {
                    scope: new_scope,
                    device_id: new_device_id,
                    application_id: new_app_id,
                    category_id: new_cat_id,
                    organization_id: new_org_id,
                    protocol_id: new_proto_id,
                    domain_id: new_domain_id,
                    traffic_role: new_role,
                    ..old_key
                };
                let start = old_key.minute_start_ms;
                let previous = old_key.fact(tally, Tier::Minute, start);
                let updated = updated_key.fact(tally, Tier::Minute, start);
                let old_insight_key =
                    insight_key(&self.fact.key, &previous, old_key.insight_meta())?;
                let new_insight_key =
                    insight_key(&self.fact.key, &updated, updated_key.insight_meta())?;
                let next_tracked = if tracked && old_insight_key != new_insight_key {
                    let minute = tally.min_event_at_ms / 60_000;
                    if updated_insights.is_none() && seen_insight_minutes.insert(minute) {
                        let delta = InsightDelta {
                            upload: i64::try_from(tally.upload_bytes).map_err(invalid)?,
                            download: i64::try_from(tally.download_bytes).map_err(invalid)?,
                            packets: i64::try_from(tally.packets).map_err(invalid)?,
                            flows: i64::try_from(tally.flow_count).map_err(invalid)?,
                        };
                        let movable = insights.can_reassign(
                            old_insight_key,
                            new_insight_key,
                            delta,
                            tally.min_event_at_ms,
                            observed_at_ms,
                        );
                        deferred_insight_moves.push((old_insight_key, new_insight_key, tally));
                        movable
                    } else {
                        let clone = updated_insights.get_or_insert_with(|| {
                            let mut cloned = insights.clone();
                            for (o, n, t) in deferred_insight_moves.drain(..) {
                                let _ = reassign_insight(&mut cloned, o, n, t, observed_at_ms);
                            }
                            cloned
                        });
                        reassign_insight(
                            clone,
                            old_insight_key,
                            new_insight_key,
                            tally,
                            observed_at_ms,
                        )?
                    }
                } else {
                    tracked
                };
                let changed = updated_key != old_key || next_tracked != tracked;
                cold_changed |= changed;
                let next_version = if changed {
                    row.contrib_version.saturating_add(1)
                } else {
                    row.contrib_version
                };
                match updated_cold_rows.entry((updated_key, next_tracked)) {
                    Entry::Vacant(entry) => {
                        entry.insert((tally, next_version));
                    }
                    Entry::Occupied(mut entry) => {
                        let (acc_tally, acc_ver) = entry.get_mut();
                        *acc_tally = acc_tally.checked_add(tally)?;
                        *acc_ver = (*acc_ver).max(next_version);
                    }
                }
                cold_transfers.push((old_key, updated_key, tally));
            }
            if cold_changed || updated_cold_rows.len() != loaded.rows.len() {
                loaded_cold = Some((session_id, loaded));
            }
        }

        if let (Some(contrib_archive), Some((session_id, loaded))) = (contrib_archive, loaded_cold)
        {
            let session_key_hash = xxh3_64(session_id.as_bytes());
            let mut replacement_rows = Vec::with_capacity(updated_cold_rows.len());
            for ((key, insight_tracked), (tally, version)) in updated_cold_rows {
                replacement_rows.push(contribution_to_cold_row(
                    &session_id,
                    session_key_hash,
                    key,
                    tally,
                    insight_tracked,
                    version,
                )?);
            }
            let committed_checkpoint = match archive {
                Some(archive_read) => archive_read.checkpoint()?,
                None => None,
            };
            let uncommitted_checkpoint = Some(committed_checkpoint.unwrap_or(0) + 1);
            let new_state = ContribArchiveState {
                retained_from_ms: loaded.state.retained_from_ms.max(day_from),
                through: ingest.acknowledged_through().or(loaded.state.through),
                checkpoint: loaded.state.checkpoint.max(uncommitted_checkpoint),
            };
            contrib_archive.replace_session_buckets(
                Some(loaded.generation),
                &session_id,
                &replacement_rows,
                new_state,
            )?;
        }

        self.attribution = merged_attribution;
        self.fact.device_id = new_device_id;
        self.fact.scope = new_scope;
        self.fact.application_id = new_app_id;
        self.fact.category_id = new_cat_id;
        self.fact.organization_id = new_org_id;
        self.fact.protocol_id = new_proto_id;
        self.fact.domain_id = new_domain_id;

        for (old_key, updated_key, tally) in cold_transfers {
            if let Some(changes) = &mut traffic.behavior {
                changes.record(ingest, self.fact.key, Some(old_key), updated_key, tally);
            }
            reattribute_contribution_traffic(
                old_key,
                updated_key,
                tally,
                observed_at_ms,
                traffic,
                archive,
            )?;
        }
        if let Some(updated_insights) = updated_insights {
            *insights = updated_insights;
        } else {
            for (old_insight_key, new_insight_key, tally) in deferred_insight_moves {
                let _ = reassign_insight(
                    insights,
                    old_insight_key,
                    new_insight_key,
                    tally,
                    observed_at_ms,
                )?;
            }
        }

        for (key, mut value) in std::mem::take(&mut self.contributions).0 {
            let updated_key = ContributionKey {
                scope: new_scope,
                device_id: new_device_id,
                application_id: new_app_id,
                category_id: new_cat_id,
                organization_id: new_org_id,
                protocol_id: new_proto_id,
                domain_id: new_domain_id,
                traffic_role: new_role,
                ..key
            };
            let kept = apply_contribution_reattribution(
                &self.fact.key,
                key,
                updated_key,
                value.total,
                value.tracked(),
                observed_at_ms,
                traffic,
                insights,
                archive,
            )?;
            if let Some(changes) = &mut traffic.behavior {
                changes.record(ingest, self.fact.key, Some(key), updated_key, value.total);
            }
            if !kept {
                value.insight = TrackedInsight::None;
            }
            self.contributions.insert(updated_key, value)?;
        }
        Ok(())
    }

    pub(super) fn add(
        &mut self,
        ingest: &DurabilityPipeline,
        flow: &Flow,
        event_at_ms: i64,
        projection: &mut TrafficProjection,
        archive: Option<&ArchiveRead<'_>>,
    ) -> io::Result<Option<InsightKey>> {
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
        let Some((tier, bucket_start_ms)) = projection.layout.bucket(event_at_ms)? else {
            return Ok(None);
        };
        let key = ContributionKey::for_session(
            self,
            Tier::Minute.floor(event_at_ms),
            RemoteIpId(id(ingest, RemoteIp, &flow.remote_ip.to_string())?),
        );
        let total = ContributionTally {
            upload_bytes: flow.upload_bytes,
            download_bytes: flow.download_bytes,
            packets: flow.packets,
            flow_count: 1,
            min_event_at_ms: event_at_ms,
            max_event_at_ms: event_at_ms,
            event_count: 1,
        };
        let fact = key.fact(total, tier, bucket_start_ms);
        projection.prepare_archive_bucket(archive, tier, bucket_start_ms)?;
        projection
            .aggregate
            .apply_fact(&fact)
            .map_err(aggregate_error)?;
        self.contributions.insert(
            key,
            ContributionValue {
                total,
                insight: TrackedInsight::All,
            },
        )?;
        if let Some(changes) = &mut projection.behavior {
            changes.record(ingest, self.fact.key, None, key, total);
        }
        Ok(Some(insight_key(
            &self.fact.key,
            &fact,
            key.insight_meta(),
        )?))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_contribution_reattribution(
    session_key: &FlowSessionKey,
    old_key: ContributionKey,
    updated_key: ContributionKey,
    total: ContributionTally,
    tracked: Option<ContributionTally>,
    observed_at_ms: i64,
    traffic: &mut TrafficProjection,
    insights: &mut InsightMinutes,
    archive: Option<&ArchiveRead<'_>>,
) -> io::Result<bool> {
    let (previous, updated) = reattribute_contribution_traffic(
        old_key,
        updated_key,
        total,
        observed_at_ms,
        traffic,
        archive,
    )?;
    let Some(tracked) = tracked else {
        return Ok(false);
    };
    let old_insight_key = insight_key(session_key, &previous, old_key.insight_meta())?;
    let new_insight_key = insight_key(session_key, &updated, updated_key.insight_meta())?;
    if old_insight_key == new_insight_key {
        return Ok(true);
    }
    reassign_insight(
        insights,
        old_insight_key,
        new_insight_key,
        tracked,
        observed_at_ms,
    )
}

pub(super) fn reattribute_contribution_traffic(
    old_key: ContributionKey,
    updated_key: ContributionKey,
    total: ContributionTally,
    observed_at_ms: i64,
    traffic: &mut TrafficProjection,
    archive: Option<&ArchiveRead<'_>>,
) -> io::Result<(TrafficFact, TrafficFact)> {
    let event_at = total.min_event_at_ms;
    let bucket = traffic.layout.bucket(event_at)?;
    let (tier, start) = bucket.unwrap_or((Tier::Minute, old_key.minute_start_ms));
    let previous = old_key.fact(total, tier, start);
    let updated = updated_key.fact(total, tier, start);
    if previous != updated
        && let Some((tier, start)) = bucket
    {
        traffic.prepare_archive_bucket(archive, tier, start)?;
        transfer(
            &mut traffic.aggregate,
            &mut traffic.next_correction_id,
            event_at,
            observed_at_ms,
            &previous,
            &updated,
        )?;
    }
    Ok((previous, updated))
}

pub(super) fn reassign_insight(
    insights: &mut InsightMinutes,
    old_key: InsightKey,
    new_key: InsightKey,
    tracked: ContributionTally,
    observed_at_ms: i64,
) -> io::Result<bool> {
    let moved = insights.reassign(
        old_key,
        new_key,
        InsightDelta {
            upload: i64::try_from(tracked.upload_bytes).map_err(invalid)?,
            download: i64::try_from(tracked.download_bytes).map_err(invalid)?,
            packets: i64::try_from(tracked.packets).map_err(invalid)?,
            flows: i64::try_from(tracked.flow_count).map_err(invalid)?,
        },
        tracked.min_event_at_ms,
        observed_at_ms,
    );
    if moved && tracked.max_event_at_ms != tracked.min_event_at_ms {
        insights
            .record(new_key, InsightDelta::default(), tracked.max_event_at_ms)
            .map_err(|error| invalid(format!("{error:?}")))?;
    }
    Ok(moved)
}

pub(super) fn cold_row_to_contribution(
    row: &ColdContribRow,
) -> io::Result<(ContributionKey, ContributionTally, bool)> {
    let ip_version = match row.ip_version {
        4 => IpVersion::V4,
        6 => IpVersion::V6,
        other => {
            return Err(invalid(format!(
                "invalid cold contribution ip_version: {other}"
            )));
        }
    };
    let key = ContributionKey {
        minute_start_ms: row.minute_start_ms,
        gateway_id: GatewayId(row.gateway_id),
        scope: FlowScope::try_from(i32::from(row.scope)).map_err(invalid)?,
        direction: Direction::try_from(i32::from(row.direction)).map_err(invalid)?,
        protocol: row.protocol,
        ip_version,
        device_id: DeviceId(row.device_id),
        application_id: ApplicationId(row.application_id),
        category_id: CategoryId(row.category_id),
        organization_id: OrganizationId(row.organization_id),
        protocol_id: ProtocolId(row.protocol_id),
        domain_id: DomainId(row.domain_id),
        remote_ip_id: RemoteIpId(row.remote_ip_id),
        traffic_role: row.traffic_role,
        transport: row.transport,
    };
    let tally = ContributionTally {
        upload_bytes: row.upload_bytes,
        download_bytes: row.download_bytes,
        packets: row.packets,
        flow_count: row.flow_count,
        min_event_at_ms: row.min_event_at_ms,
        max_event_at_ms: row.max_event_at_ms,
        event_count: 1,
    };
    Ok((key, tally, row.insight_tracked))
}

pub(super) fn contribution_to_cold_row(
    session_id: &str,
    session_key_hash: u64,
    key: ContributionKey,
    tally: ContributionTally,
    insight_tracked: bool,
    contrib_version: u32,
) -> io::Result<ColdContribRow> {
    Ok(ColdContribRow {
        session_key_hash,
        session_id: session_id.to_owned(),
        minute_start_ms: key.minute_start_ms,
        min_event_at_ms: tally.min_event_at_ms,
        max_event_at_ms: tally.max_event_at_ms,
        gateway_id: key.gateway_id.0,
        scope: u8::try_from(key.scope as i32).map_err(invalid)?,
        direction: u8::try_from(key.direction as i32).map_err(invalid)?,
        protocol: key.protocol,
        ip_version: key.ip_version as u8,
        device_id: key.device_id.0,
        application_id: key.application_id.0,
        category_id: key.category_id.0,
        organization_id: key.organization_id.0,
        protocol_id: key.protocol_id.0,
        domain_id: key.domain_id.0,
        remote_ip_id: key.remote_ip_id.0,
        upload_bytes: tally.upload_bytes,
        download_bytes: tally.download_bytes,
        packets: tally.packets,
        flow_count: tally.flow_count,
        traffic_role: key.traffic_role,
        transport: key.transport,
        insight_tracked,
        contrib_version,
    })
}

pub(super) fn transfer(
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
            aggregate.reset_correction_log();
            result = aggregate.apply_attribution(event_at_ms, &debit, &credit);
        }
        result.map_err(aggregate_error)?;
        *next_id += 2;
    }
    Ok(())
}
