use super::*;

type RecognitionGroupKey = (ApplicationId, ProtocolId, DomainId, bool, bool, Vec<String>);

/// Self-contained hot snapshot + pinned cold session archive scan that executes
/// all diagnostics cold Parquet I/O without holding the engine mutex.
pub struct DiagnosticsColdScan {
    unique_window: TimeWindow,
    hot_unique_count: u64,
    hot_unique_candidates: Vec<(u64, i64, Arc<str>)>,
    recog_window: TimeWindow,
    recog_effective_from: i64,
    recog_summary: RecognitionSessionSummary,
    recog_grouped: BTreeMap<RecognitionGroupKey, u64>,
    recog_hot_ids: HashSet<Arc<str>>,
    recog_truncated_by_budget: bool,
    cold: Option<(Arc<SessionArchive>, ColdQuerySnapshot<SessionArchiveState>)>,
}

impl DiagnosticsColdScan {
    /// Run cold session counting and recognition grouping on the pinned
    /// immutable snapshot. Safe to call after dropping the `TrafficEngine` lock.
    ///
    /// # Errors
    ///
    /// Returns an error if reading or verifying cold Parquet parts fails or the
    /// scan budget is exceeded.
    pub fn execute(
        mut self,
        budget: &SessionScanBudget,
    ) -> Result<(u64, RecognitionSessionSummary, u64, u64), QueryError> {
        let unique_started = Instant::now();
        let unique_count = if let Some((archive, snapshot)) = &self.cold
            && self.unique_window.from_ms < self.unique_window.to_ms
        {
            let hot_candidates: Vec<HotSessionCandidate<'_>> = self
                .hot_unique_candidates
                .iter()
                .map(|(gateway_id, started_at_ms, id)| HotSessionCandidate {
                    gateway_id: *gateway_id,
                    started_at_ms: *started_at_ms,
                    session_id: id.as_ref(),
                })
                .collect();
            let (cold_count, _) = archive.count_unique_sessions_in_snapshot(
                snapshot,
                self.unique_window.from_ms,
                self.unique_window.to_ms,
                &hot_candidates,
                Some(budget),
            )?;
            self.hot_unique_count.saturating_add(cold_count)
        } else {
            self.hot_unique_count
        };
        let unique_ms = u64::try_from(unique_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let recognition_started = Instant::now();
        if !self.recog_truncated_by_budget
            && self.recog_effective_from < self.recog_window.to_ms
            && let Some((archive, snapshot)) = &self.cold
        {
            let mut visited = 0usize;
            let mut truncated_by_budget = false;
            match archive.visit_recognition_rows_in_snapshot(
                snapshot,
                self.recog_effective_from,
                self.recog_window.to_ms,
                &mut |row| {
                    if self.recog_hot_ids.contains(row.session_id) {
                        return Ok(());
                    }
                    if visited % 4096 == 0 && budget.check_deadline().is_err() {
                        truncated_by_budget = true;
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "query deadline"));
                    }
                    visited += 1;
                    if has_traffic(row.upload_bytes, row.download_bytes, row.packets) {
                        let (has_domain_app, has_ndpi_app, unmatched_ndpi) =
                            extract_recognition_evidence(row.evidence_json);
                        *self
                            .recog_grouped
                            .entry((
                                ApplicationId(row.application_id),
                                ProtocolId(row.protocol_id),
                                DomainId(row.domain_id),
                                has_domain_app,
                                has_ndpi_app,
                                unmatched_ndpi,
                            ))
                            .or_default() += 1;
                    }
                    Ok(())
                },
            ) {
                Ok(()) => {}
                Err(error) if truncated_by_budget && error.kind() == io::ErrorKind::Interrupted => {
                    self.recog_truncated_by_budget = true;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let recognition_ms =
            u64::try_from(recognition_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if self.recog_truncated_by_budget {
            self.recog_summary.recognition_truncated = true;
            self.recog_summary.deadline_hit = true;
        }
        self.recog_summary.groups = self
            .recog_grouped
            .into_iter()
            .map(
                |(
                    (
                        application_id,
                        protocol_id,
                        domain_id,
                        has_domain_application_evidence,
                        has_ndpi_application_evidence,
                        unmatched_ndpi,
                    ),
                    count,
                )| RecognitionSessionGroup {
                    application_id,
                    protocol_id,
                    domain_id,
                    has_domain_application_evidence,
                    has_ndpi_application_evidence,
                    unmatched_ndpi,
                    count,
                },
            )
            .collect();
        Ok((unique_count, self.recog_summary, unique_ms, recognition_ms))
    }
}

impl TrafficEngine {
    /// Read cumulative snapshots of traffic-bearing sessions (**hot-only**).
    ///
    /// Only inspects in-memory hot projection sessions and does not scan cold
    /// `sessions-archive` Parquet parts. Use [`Self::session_page`] for merged
    /// hot+cold pagination or [`Self::session_by_id`] for point lookups.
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

    /// Read cumulative snapshots and attribution details of traffic-bearing
    /// sessions (**hot-only**).
    ///
    /// Only inspects in-memory hot projection sessions. Use [`Self::session_page`]
    /// for merged hot+cold pagination or [`Self::session_by_id`] for point lookups.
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

    /// First `last_seen_at_ms` that the session archive can still return.
    ///
    /// Query callers use this to separate the requested window from the
    /// retained session coverage; rows before the cutoff are not available.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or the archive manifest cannot
    /// be read.
    pub fn sessions_retained_from_ms(&self) -> io::Result<i64> {
        if let Some(cutoff) = self.sessions_retained_from_ms {
            return Ok(cutoff);
        }
        Ok(SessionArchiveRead::new(self.session_archive.as_deref())
            .snapshot()?
            .map_or(0, |snapshot| {
                snapshot.manifest.state.sessions_retained_from_ms
            }))
    }

    /// Point lookup for one session by canonical session ID.
    ///
    /// Checks the hot projection in O(1) first, then falls back to the cold
    /// `sessions-archive` `.sidx` index and single-row Parquet read.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or the cold archive cannot be read.
    pub fn session_by_id(&self, id: &str) -> io::Result<Option<OwnedSessionRecord>> {
        let projection = self.projection()?;
        let parsed = parse_session_id(id);
        let gateway_key = parsed.and_then(|(gateway, key)| {
            let gw_id = self.ingest.dictionary_id(Gateway, gateway)?;
            Some((
                gw_id,
                FlowSessionKey {
                    gateway_id: GatewayId(gw_id),
                    ..key
                },
            ))
        });
        if let Some((_, key)) = gateway_key
            && let Some(session) = projection.sessions.get(&key)
            && session.has_traffic()
        {
            let visible = last_seen_sort_value(session.fact.last_seen_at_ms)
                >= self.sessions_retained_from_ms()?;
            return Ok(visible.then(|| OwnedSessionRecord::from_hot(session)));
        }
        let Some(archive) = &self.session_archive else {
            return Ok(None);
        };
        let Some(row) =
            archive.lookup_session_for_gateway(id, gateway_key.map(|(gw_id, _)| gw_id))?
        else {
            return Ok(None);
        };
        Self::cold_session_to_owned(&self.ingest, row).map(Some)
    }

    /// Count retained hot and cold rows. The cold manifest supplies counts for
    /// parts wholly inside retention. Only parts crossing the cutoff need a scan.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required, the scan exceeds its limits,
    /// or cold session data cannot be read.
    pub fn session_counts_summary(&self) -> io::Result<SessionCountsSummary> {
        let query = QueryEngine::new(QueryLimits::from_env()).map_err(session_query_io_error)?;
        self.session_counts_summary_with_budget(&query.session_scan_budget())
            .map_err(session_query_io_error)
    }

    /// Count retained rows using the caller's budget for cold boundary scans.
    ///
    /// # Errors
    /// Returns an error if recovery is required, the scan exceeds its limits,
    /// or cold session data cannot be read.
    pub fn session_counts_summary_with_budget(
        &self,
        budget: &SessionScanBudget,
    ) -> Result<SessionCountsSummary, QueryError> {
        let projection = self.projection()?;
        budget.check_deadline()?;
        let archive = SessionArchiveRead::new(self.session_archive.as_deref());
        let snapshot = archive.snapshot()?;
        let cutoff = snapshot.map_or(0, |snapshot| {
            snapshot.manifest.state.sessions_retained_from_ms
        });
        let mut hot_len: u64 = 0;
        let mut hot_active: u64 = 0;
        for session in projection.sessions.values() {
            if last_seen_sort_value(session.fact.last_seen_at_ms) >= cutoff {
                hot_len += 1;
                hot_active +=
                    u64::from(session.has_traffic() && session.fact.ended_at_ms.is_none());
            }
        }
        let cold_total_rows =
            if let Some((archive, snapshot)) = self.session_archive.as_ref().zip(snapshot) {
                archive.count_retained_rows(snapshot, budget)?
            } else {
                0
            };
        budget.check_deadline()?;
        Ok(SessionCountsSummary {
            hot_len,
            hot_active,
            cold_total_rows,
            total_sessions: hot_len.saturating_add(cold_total_rows),
        })
    }

    pub(super) fn cold_session_to_owned(
        ingest: &DurabilityPipeline,
        row: ColdSessionRow,
    ) -> io::Result<OwnedSessionRecord> {
        let ip_version = match row.ip_version {
            4 => IpVersion::V4,
            6 => IpVersion::V6,
            other => return Err(invalid(format!("invalid cold session ip_version: {other}"))),
        };
        let client_ip = crate::cold::bytes_to_ip(row.ip_version, &row.client_ip)?;
        let remote_ip = crate::cold::bytes_to_ip(row.ip_version, &row.remote_ip)?;
        if (ip_version == IpVersion::V4 && (!client_ip.is_ipv4() || !remote_ip.is_ipv4()))
            || (ip_version == IpVersion::V6 && (!client_ip.is_ipv6() || !remote_ip.is_ipv6()))
        {
            return Err(invalid(
                "cold session ip_version disagrees with address bytes",
            ));
        }
        let policy_flow = match (row.policy_boot_id, row.policy_flow_id) {
            (Some(boot_id), Some(flow_id)) => Some(PolicyFlowRef {
                boot_id: BootId(boot_id),
                flow_id: PolicyFlowId(flow_id),
            }),
            (None, None) => None,
            _ => return Err(invalid("inconsistent cold session policy_flow fields")),
        };
        let resolve_required = |kind: DictionaryKind, dict_id: u64, default_zero: &str| {
            if dict_id == 0 {
                Ok(default_zero.to_owned())
            } else {
                ingest
                    .resolve(kind, dict_id)
                    .map(str::to_owned)
                    .ok_or_else(|| invalid(format!("missing {kind:?} dictionary entry {dict_id}")))
            }
        };
        let domain = if row.domain_id == 0 {
            None
        } else {
            Some(resolve_required(Domain, row.domain_id, "")?)
        };
        let fact = FlowSessionFact {
            key: FlowSessionKey {
                gateway_id: GatewayId(row.gateway_id),
                ip_version,
                protocol: row.protocol,
                client_ip,
                client_port: row.client_port,
                remote_ip,
                remote_port: row.remote_port,
                direction: Direction::try_from(i32::from(row.direction)).map_err(invalid)?,
                started_at_ms: u64::try_from(row.started_at_ms).map_err(invalid)?,
            },
            policy_flow,
            scope: FlowScope::try_from(i32::from(row.scope)).map_err(invalid)?,
            last_seen_at_ms: u64::try_from(row.last_seen_at_ms).map_err(invalid)?,
            ended_at_ms: row
                .ended_at_ms
                .map(u64::try_from)
                .transpose()
                .map_err(invalid)?,
            lifecycle: FlowLifecycle::try_from(i32::from(row.lifecycle)).map_err(invalid)?,
            device_id: DeviceId(row.device_id),
            application_id: ApplicationId(row.application_id),
            category_id: CategoryId(row.category_id),
            organization_id: OrganizationId(row.organization_id),
            protocol_id: ProtocolId(row.protocol_id),
            domain_id: DomainId(row.domain_id),
            upload_bytes: row.upload_bytes,
            download_bytes: row.download_bytes,
            packets: row.packets,
            revision: row.revision,
        };
        let attribution = FlowAttribution {
            domain,
            organization_id: resolve_required(Organization, row.organization_id, "unknown")?,
            application_id: resolve_required(Application, row.application_id, "unknown")?,
            category_id: resolve_required(Category, row.category_id, "unknown")?,
            traffic_role: row.traffic_role,
            protocol_id: resolve_required(Protocol, row.protocol_id, "unknown")?,
            organization_confidence: row.org_conf,
            application_confidence: row.app_conf,
            protocol_confidence: row.proto_conf,
            confidence: row.conf,
            reason: row.reason,
            evidence_json: row.evidence_json,
        };
        Ok(OwnedSessionRecord {
            fact,
            attribution,
            path_type: row.path_type,
            nat: row.nat,
            source_segment: row.source_segment,
            destination_segment: row.destination_segment,
            contributions: None,
        })
    }

    /// Scan traffic-bearing sessions, charging all examined rows before filtering.
    ///
    /// # Errors
    /// Returns an error if recovery is required or the session query exceeds its limits.
    pub fn bounded_session_records<'a>(
        &'a self,
        budget: &'a SessionScanBudget,
    ) -> Result<impl Iterator<Item = Result<FlowSessionRecord<'a>, QueryError>>, QueryError> {
        let cutoff = self.sessions_retained_from_ms()?;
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
                Some(charged.map(|()| {
                    (session.has_traffic()
                        && last_seen_sort_value(session.fact.last_seen_at_ms) >= cutoff)
                        .then_some(record)
                }))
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
        let (from, to) = window.map_or((i64::MIN, None), |(from, to)| {
            (last_seen_sort_value(from), Some(last_seen_sort_value(to)))
        });
        let from = from.max(self.sessions_retained_from_ms()?);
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
            } else {
                hot_last_seen_iter(
                    index,
                    from,
                    to,
                    cursor.filter(|(time, _)| cursor_in_window(*time)),
                    descending,
                )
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

    /// Scan traffic-bearing sessions whose last-seen timestamp is in `[from, to)`.
    pub fn window_session_records<'a>(
        &'a self,
        budget: &'a SessionScanBudget,
        from: u64,
        to: u64,
    ) -> Result<impl Iterator<Item = Result<FlowSessionRecord<'a>, QueryError>>, QueryError> {
        Ok(self
            .last_seen_session_records(budget, None, false, Some((from, to)))?
            .map(|entry| entry.map(|(_, record)| record)))
    }

    /// Return one page of traffic-bearing sessions merged across hot and cold
    /// storage in `(last_seen_at_ms, session_id)` order (or descending
    /// `last_seen_at_ms` with ascending `session_id`), deduplicated hot-first.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required, the scan exceeds `budget`, or
    /// cold session data cannot be read.
    pub fn session_page(
        &self,
        budget: &SessionScanBudget,
        window: Option<(u64, u64)>,
        cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
    ) -> Result<Vec<OwnedSessionRecord>, QueryError> {
        let (rows, _) = self.session_page_inner(budget, window, cursor, descending, limit, None)?;
        Ok(rows)
    }

    /// Return one page of traffic-bearing sessions matching `filter` merged
    /// across hot and cold storage in `(last_seen_at_ms, session_id)` order,
    /// using manifest `dict_refs` pruning and projected cold column reads.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required, the scan exceeds `budget`, or
    /// cold session data cannot be read.
    pub fn session_page_filtered(
        &self,
        budget: &SessionScanBudget,
        window: Option<(u64, u64)>,
        cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
        filter: SessionPageFilter,
    ) -> Result<Vec<OwnedSessionRecord>, QueryError> {
        let active_filter = (!filter.is_empty()).then_some(filter);
        let (rows, _) =
            self.session_page_inner(budget, window, cursor, descending, limit, active_filter)?;
        Ok(rows)
    }

    #[cfg(test)]
    pub(crate) fn session_page_with_stats(
        &self,
        budget: &SessionScanBudget,
        window: Option<(u64, u64)>,
        cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
    ) -> Result<(Vec<OwnedSessionRecord>, ColdSessionPageStats), QueryError> {
        self.session_page_inner(budget, window, cursor, descending, limit, None)
    }

    #[doc(hidden)]
    pub fn session_page_filtered_with_stats(
        &self,
        budget: &SessionScanBudget,
        window: Option<(u64, u64)>,
        cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
        filter: SessionPageFilter,
    ) -> Result<(Vec<OwnedSessionRecord>, SessionPageFilteredStats), QueryError> {
        let active_filter = (!filter.is_empty()).then_some(filter);
        let (rows, stats) =
            self.session_page_inner(budget, window, cursor, descending, limit, active_filter)?;
        Ok((
            rows,
            SessionPageFilteredStats {
                parts_total: stats.parts_total,
                parts_examined: stats.parts_examined,
                parts_skipped: stats.parts_skipped,
                row_groups_decoded: stats.row_groups_decoded,
                rows_decoded: stats.rows_decoded,
                columns_projected_max: stats.columns_projected_max,
            },
        ))
    }

    #[allow(clippy::too_many_lines)]
    fn session_page_inner(
        &self,
        budget: &SessionScanBudget,
        window: Option<(u64, u64)>,
        cursor: Option<(i64, &str)>,
        descending: bool,
        limit: usize,
        filter: Option<SessionPageFilter>,
    ) -> Result<(Vec<OwnedSessionRecord>, ColdSessionPageStats), QueryError> {
        let projection = self.projection()?;
        budget.check_deadline()?;

        let (from, to) = window.map_or((i64::MIN, None), |(from, to)| {
            (last_seen_sort_value(from), Some(last_seen_sort_value(to)))
        });
        let from = from.max(self.sessions_retained_from_ms()?);
        if limit == 0
            || to.is_some_and(|t| from >= t)
            || cursor.is_some_and(|(time, _)| {
                if descending {
                    time < from
                } else {
                    to.is_some_and(|t| time >= t)
                }
            })
        {
            return Ok((Vec::new(), ColdSessionPageStats::default()));
        }

        let effective_cursor =
            cursor.filter(|(time, _)| *time >= from && to.is_none_or(|t| *time < t));
        let effective_cursor_key =
            effective_cursor.map(|(time, id)| (query_time_key(time, descending), id));

        let cold_snapshot = self
            .session_archive
            .as_deref()
            .map(SessionArchive::pin_for_query)
            .transpose()?
            .flatten();

        let (cold_plans, mut cold_stats) =
            if let (Some(archive), Some(snapshot)) = (&self.session_archive, &cold_snapshot) {
                archive.plan_page_row_groups(
                    snapshot,
                    from,
                    to,
                    effective_cursor,
                    descending,
                    limit,
                    budget,
                    filter,
                )?
            } else {
                (Vec::new(), ColdSessionPageStats::default())
            };

        let empty_superseded = BTreeMap::new();
        let superseded_sessions = cold_snapshot
            .as_ref()
            .map_or(&empty_superseded, |snap| &snap.manifest.superseded_sessions);

        let hot_ids: HashSet<&str> = if filter.is_some() && !cold_plans.is_empty() {
            projection
                .sessions
                .values()
                .filter(|session| session.has_traffic())
                .filter_map(|session| session.cursor_id.as_deref())
                .collect()
        } else {
            HashSet::new()
        };

        let mut cold_groups: Vec<ColdGroupState> = cold_plans
            .into_iter()
            .map(|plan| ColdGroupState {
                plan,
                reader: None,
                buffer: VecDeque::new(),
                exhausted: false,
            })
            .collect();

        let mut hot_iter = hot_last_seen_iter(
            &projection.sessions_by_last_seen,
            from,
            to,
            effective_cursor,
            descending,
        );
        let mut heap = BinaryHeap::new();

        if let Some(((_, id_opt), &key)) = hot_iter.next() {
            let id = id_opt.as_deref().expect("indexed session ID").to_owned();
            let time_key = query_time_key(
                last_seen_sort_value(projection.sessions[&key].fact.last_seen_at_ms),
                descending,
            );
            heap.push(SessionMergeEntry {
                time_key,
                id,
                rank: 0,
                rev_seq: 0,
                kind: SessionMergeKind::Hot { key },
            });
        }

        for (rg_idx_in_vec, group) in cold_groups.iter().enumerate() {
            let (time_key, id) =
                cold_group_lower_bound(&group.plan, from, to, effective_cursor, descending);
            heap.push(SessionMergeEntry {
                time_key,
                id,
                rank: 2,
                rev_seq: u64::MAX - group.plan.entry.seq,
                kind: SessionMergeKind::ColdUndecoded { rg_idx_in_vec },
            });
        }

        let mut results = Vec::with_capacity(limit.min(1024));
        let mut seen_ids = HashSet::new();

        while results.len() < limit {
            let Some(entry) = heap.pop() else {
                break;
            };
            match entry.kind {
                SessionMergeKind::Hot { key } => {
                    let session = &projection.sessions[&key];
                    budget.charge_page_row(session.record())?;
                    let matches_filter = filter.is_none_or(|f| {
                        f.matches_ids(
                            session.fact.application_id.0,
                            session.fact.protocol_id.0,
                            session.fact.category_id.0,
                        )
                    });
                    if matches_filter && seen_ids.insert(entry.id) {
                        results.push(OwnedSessionRecord::from_hot(session));
                    }
                    if results.len() < limit
                        && let Some(((_, next_id_opt), &next_key)) = hot_iter.next()
                    {
                        let next_id = next_id_opt
                            .as_deref()
                            .expect("indexed session ID")
                            .to_owned();
                        let next_time_key = query_time_key(
                            last_seen_sort_value(
                                projection.sessions[&next_key].fact.last_seen_at_ms,
                            ),
                            descending,
                        );
                        heap.push(SessionMergeEntry {
                            time_key: next_time_key,
                            id: next_id,
                            rank: 0,
                            rev_seq: 0,
                            kind: SessionMergeKind::Hot { key: next_key },
                        });
                    }
                }
                SessionMergeKind::ColdUndecoded { rg_idx_in_vec } => {
                    let archive = self
                        .session_archive
                        .as_ref()
                        .expect("cold groups require session_archive");
                    if let Some((next_tk, next_id)) = self.advance_cold_group(
                        archive,
                        projection,
                        &hot_ids,
                        &mut cold_groups[rg_idx_in_vec],
                        budget,
                        &mut cold_stats,
                        from,
                        to,
                        effective_cursor,
                        effective_cursor_key,
                        superseded_sessions,
                        descending,
                        limit.saturating_sub(results.len()),
                        filter,
                    )? {
                        let seq = cold_groups[rg_idx_in_vec].plan.entry.seq;
                        heap.push(SessionMergeEntry {
                            time_key: next_tk,
                            id: next_id,
                            rank: 1,
                            rev_seq: u64::MAX - seq,
                            kind: SessionMergeKind::ColdDecoded { rg_idx_in_vec, seq },
                        });
                    }
                }
                SessionMergeKind::ColdDecoded { rg_idx_in_vec, seq } => {
                    let (_, id, owned) = cold_groups[rg_idx_in_vec]
                        .buffer
                        .pop_front()
                        .expect("ColdDecoded must have buffered row");
                    if seen_ids.insert(id) {
                        results.push(owned);
                    }
                    if results.len() < limit {
                        let archive = self
                            .session_archive
                            .as_ref()
                            .expect("cold groups require session_archive");
                        if let Some((next_tk, next_id)) = self.advance_cold_group(
                            archive,
                            projection,
                            &hot_ids,
                            &mut cold_groups[rg_idx_in_vec],
                            budget,
                            &mut cold_stats,
                            from,
                            to,
                            effective_cursor,
                            effective_cursor_key,
                            superseded_sessions,
                            descending,
                            limit.saturating_sub(results.len()),
                            filter,
                        )? {
                            heap.push(SessionMergeEntry {
                                time_key: next_tk,
                                id: next_id,
                                rank: 1,
                                rev_seq: u64::MAX - seq,
                                kind: SessionMergeKind::ColdDecoded { rg_idx_in_vec, seq },
                            });
                        }
                    }
                }
            }
        }

        Ok((results, cold_stats))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn advance_cold_group(
        &self,
        archive: &SessionArchive,
        projection: &Projection,
        hot_ids: &HashSet<&str>,
        group: &mut ColdGroupState,
        budget: &SessionScanBudget,
        stats: &mut ColdSessionPageStats,
        cold_from: i64,
        to: Option<i64>,
        effective_cursor: Option<(i64, &str)>,
        effective_cursor_key: Option<(i64, &str)>,
        superseded_sessions: &BTreeMap<String, u64>,
        descending: bool,
        remaining_limit: usize,
        filter: Option<SessionPageFilter>,
    ) -> Result<Option<(i64, String)>, QueryError> {
        if let Some((tk, id, _)) = group.buffer.front() {
            return Ok(Some((*tk, id.clone())));
        }
        if group.exhausted {
            return Ok(None);
        }

        let seq = group.plan.entry.seq;
        let can_stream = !descending || group.plan.min_last_seen_ms == group.plan.max_last_seen_ms;
        if let Some(filter) = filter {
            if can_stream {
                if group.reader.is_none() {
                    let reader =
                        archive.open_filtered_row_group_reader(&group.plan, filter, budget)?;
                    stats.columns_projected_max = stats
                        .columns_projected_max
                        .max(reader.projected_col_count());
                    group.reader = Some(ColdGroupReader::Filtered(reader));
                    stats.row_groups_decoded += 1;
                }
                while group.buffer.is_empty() && !group.exhausted {
                    let batch = {
                        let Some(ColdGroupReader::Filtered(reader)) = group.reader.as_mut() else {
                            unreachable!("filtered cold group reader");
                        };
                        reader.next_batch(budget)?
                    };
                    let Some(batch) = batch else {
                        group.exhausted = true;
                        group.reader = None;
                        break;
                    };
                    let mut offsets = Vec::new();
                    let mut keys = Vec::new();
                    for item in batch {
                        if !descending && to.is_some_and(|t| item.last_seen_at_ms >= t) {
                            group.exhausted = true;
                            break;
                        }
                        if !cold_filtered_row_matches(
                            &item,
                            seq,
                            cold_from,
                            to,
                            effective_cursor_key,
                            superseded_sessions,
                            hot_ids,
                            descending,
                            filter,
                        ) {
                            continue;
                        }
                        offsets.push(item.row_offset);
                        keys.push((
                            query_time_key(item.last_seen_at_ms, descending),
                            item.session_id,
                        ));
                    }
                    if !offsets.is_empty() {
                        let rows = {
                            let Some(ColdGroupReader::Filtered(reader)) = group.reader.as_mut()
                            else {
                                unreachable!("filtered cold group reader");
                            };
                            reader.materialize_offsets(&offsets, budget)?
                        };
                        if rows.len() != keys.len() {
                            return Err(invalid(
                                "materialized cold session rows disagree with offsets",
                            )
                            .into());
                        }
                        stats.rows_decoded += rows.len();
                        for ((tk, id), row) in keys.into_iter().zip(rows) {
                            let owned = Self::cold_session_to_owned(&self.ingest, row)?;
                            group.buffer.push_back((tk, id, owned));
                        }
                    }
                    if group.exhausted {
                        group.reader = None;
                    }
                }
            } else {
                let mut reader =
                    archive.open_filtered_row_group_reader(&group.plan, filter, budget)?;
                stats.columns_projected_max = stats
                    .columns_projected_max
                    .max(reader.projected_col_count());
                stats.row_groups_decoded += 1;
                let max_ls_allowed = effective_cursor
                    .map_or(i64::MAX, |(t, _)| t)
                    .min(to.map_or(i64::MAX, |t| t.saturating_sub(1)));
                let mut matched = Vec::new();
                while let Some(batch) = reader.next_batch(budget)? {
                    let mut past_max = false;
                    for item in batch {
                        if item.last_seen_at_ms > max_ls_allowed {
                            past_max = true;
                            break;
                        }
                        if !cold_filtered_row_matches(
                            &item,
                            seq,
                            cold_from,
                            to,
                            effective_cursor_key,
                            superseded_sessions,
                            hot_ids,
                            true,
                            filter,
                        ) {
                            continue;
                        }
                        matched.push((
                            query_time_key(item.last_seen_at_ms, true),
                            item.session_id,
                            item.row_offset,
                        ));
                    }
                    if past_max {
                        break;
                    }
                }
                matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                matched.truncate(remaining_limit.max(1));
                matched.sort_by_key(|m| m.2);
                let offsets: Vec<usize> = matched.iter().map(|m| m.2).collect();
                let rows = reader.materialize_offsets(&offsets, budget)?;
                if rows.len() != matched.len() {
                    return Err(
                        invalid("materialized cold session rows disagree with offsets").into(),
                    );
                }
                stats.rows_decoded += rows.len();
                let mut collected = Vec::with_capacity(rows.len());
                for ((tk, id, _), row) in matched.into_iter().zip(rows) {
                    let owned = Self::cold_session_to_owned(&self.ingest, row)?;
                    collected.push((tk, id, owned));
                }
                collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                group.buffer = VecDeque::from(collected);
                group.exhausted = true;
            }
            return Ok(group.buffer.front().map(|(tk, id, _)| (*tk, id.clone())));
        }

        if can_stream {
            if group.reader.is_none() {
                group.reader = Some(ColdGroupReader::Full(
                    archive.open_row_group_reader(&group.plan, budget)?,
                ));
                stats.row_groups_decoded += 1;
            }
            while group.buffer.is_empty() && !group.exhausted {
                let row = {
                    let Some(ColdGroupReader::Full(reader)) = group.reader.as_mut() else {
                        unreachable!("unfiltered cold group reader");
                    };
                    reader.next_row(archive, &group.plan.entry, budget)?
                };
                let Some(row) = row else {
                    group.exhausted = true;
                    group.reader = None;
                    break;
                };
                stats.rows_decoded += 1;
                let row_id = row.session_id.clone();
                let owned = Self::cold_session_to_owned(&self.ingest, row)?;

                let ls = last_seen_sort_value(owned.fact.last_seen_at_ms);
                if !descending && to.is_some_and(|t| ls >= t) {
                    group.exhausted = true;
                    group.reader = None;
                    break;
                }
                if !cold_row_matches(
                    ls,
                    &row_id,
                    &owned.fact.key,
                    seq,
                    cold_from,
                    to,
                    effective_cursor_key,
                    superseded_sessions,
                    projection,
                    descending,
                ) {
                    continue;
                }
                group
                    .buffer
                    .push_back((query_time_key(ls, descending), row_id, owned));
            }
        } else {
            let mut reader = archive.open_row_group_reader(&group.plan, budget)?;
            stats.row_groups_decoded += 1;
            let max_ls_allowed = effective_cursor
                .map_or(i64::MAX, |(t, _)| t)
                .min(to.map_or(i64::MAX, |t| t.saturating_sub(1)));
            let mut collected = Vec::new();
            while let Some(row) = reader.next_row(archive, &group.plan.entry, budget)? {
                stats.rows_decoded += 1;
                let ls = row.last_seen_at_ms;
                if ls > max_ls_allowed {
                    break;
                }
                if ls < cold_from {
                    continue;
                }
                let row_id = row.session_id.clone();
                let owned = Self::cold_session_to_owned(&self.ingest, row)?;
                if !cold_row_matches(
                    ls,
                    &row_id,
                    &owned.fact.key,
                    seq,
                    cold_from,
                    to,
                    effective_cursor_key,
                    superseded_sessions,
                    projection,
                    true,
                ) {
                    continue;
                }
                collected.push((query_time_key(ls, true), row_id, owned));
            }
            collected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            group.buffer = VecDeque::from(collected);
            group.exhausted = true;
        }

        Ok(group.buffer.front().map(|(tk, id, _)| (*tk, id.clone())))
    }

    /// Look up the durable traffic device ID for a gateway and six-byte MAC address.
    #[must_use]
    pub fn device_id(&self, gateway: &str, mac: &[u8]) -> Option<DeviceId> {
        device_value(gateway, mac)
            .and_then(|value| self.ingest.dictionary_id(Device, &value))
            .map(DeviceId)
    }

    /// Count each session once when its observed span overlaps the window,
    /// deduplicating hot-first across hot projection and cold `sessions-archive`.
    ///
    /// Cold partitions are pruned by `[min_started_at_ms, max_last_seen_ms]`
    /// and `sessions_retained_from_ms`; non-overlapping interior partitions are
    /// counted via manifest `row_count` and sidecar lookups for shadowed
    /// rows. Only boundary partitions read projected Parquet columns.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or the cold archive cannot be read.
    pub fn unique_session_count(&self, window: TimeWindow) -> io::Result<u64> {
        self.unique_session_count_inner(window, None)
            .map(|(count, _)| count)
            .map_err(session_query_io_error)
    }

    /// Count distinct sessions while charging cold boundary scans and sidecar
    /// lookups to the caller's budget.
    ///
    /// # Errors
    /// Returns an error if recovery is required, the scan exceeds its limits,
    /// or cold session data cannot be read.
    pub fn unique_session_count_with_budget(
        &self,
        window: TimeWindow,
        budget: &SessionScanBudget,
    ) -> Result<u64, QueryError> {
        self.unique_session_count_inner(window, Some(budget))
            .map(|(count, _)| count)
    }

    #[cfg(test)]
    pub(crate) fn unique_session_count_with_stats(
        &self,
        window: TimeWindow,
    ) -> io::Result<(u64, ColdUniqueCountStats)> {
        self.unique_session_count_inner(window, None)
            .map_err(session_query_io_error)
    }

    fn unique_session_count_inner(
        &self,
        window: TimeWindow,
        budget: Option<&SessionScanBudget>,
    ) -> Result<(u64, ColdUniqueCountStats), QueryError> {
        if window.from_ms >= window.to_ms {
            return Ok((0, ColdUniqueCountStats::default()));
        }
        let projection = self.projection()?;
        let window = TimeWindow {
            from_ms: window.from_ms.max(self.sessions_retained_from_ms()?),
            ..window
        };
        if window.from_ms >= window.to_ms {
            return Ok((0, ColdUniqueCountStats::default()));
        }
        let hot_count = count_sessions(window, projection.sessions.values().map(|s| &s.fact))?;
        let Some(archive) = &self.session_archive else {
            return Ok((hot_count, ColdUniqueCountStats::default()));
        };
        let Some(snapshot) = archive.pin_for_query()? else {
            return Ok((hot_count, ColdUniqueCountStats::default()));
        };
        if snapshot.manifest.entries.is_empty() {
            return Ok((hot_count, ColdUniqueCountStats::default()));
        }
        drop(snapshot);

        enum CandidateId<'a> {
            Borrowed(&'a str),
            Owned(usize),
        }
        let mut owned_ids: Vec<String> = Vec::new();
        let mut hot_meta = Vec::new();
        for session in projection.sessions.values() {
            if !session.has_traffic() {
                continue;
            }
            let Ok(st) = i64::try_from(session.fact.key.started_at_ms) else {
                continue;
            };
            if Self::hot_session_shadows_cold_window(st, window) {
                let id_ref = if let Some(id) = session.cursor_id.as_deref() {
                    CandidateId::Borrowed(id)
                } else {
                    let idx = owned_ids.len();
                    owned_ids.push(session.session_id(&self.ingest)?);
                    CandidateId::Owned(idx)
                };
                hot_meta.push((session.fact.key.gateway_id.0, st, id_ref));
            }
        }
        let hot_candidates: Vec<HotSessionCandidate<'_>> = hot_meta
            .iter()
            .map(|&(gateway_id, started_at_ms, ref id_ref)| {
                let session_id = match id_ref {
                    CandidateId::Borrowed(s) => s,
                    CandidateId::Owned(idx) => owned_ids[*idx].as_str(),
                };
                HotSessionCandidate {
                    gateway_id,
                    started_at_ms,
                    session_id,
                }
            })
            .collect();
        let (cold_count, stats) =
            archive.count_unique_sessions(window.from_ms, window.to_ms, &hot_candidates, budget)?;
        Ok((hot_count.saturating_add(cold_count), stats))
    }

    fn hot_session_shadows_cold_window(started_at_ms: i64, window: TimeWindow) -> bool {
        started_at_ms < window.to_ms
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
    /// O(1) lookup of one device's all-time `last_traffic_seen` timestamp.
    pub fn device_last_traffic_seen_one(&self, device_id: DeviceId) -> io::Result<Option<i64>> {
        if device_id == DeviceId::UNIDENTIFIED {
            return Ok(None);
        }
        let projection = self.projection()?;
        projection
            .device_last_traffic_seen
            .get(&device_id)
            .copied()
            .map(|ts| i64::try_from(ts).map_err(invalid))
            .transpose()
    }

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
                projection
                    .summaries
                    .device_last_traffic
                    .query_window(window, &mut by_device)?;
            }
        }
        Ok(by_device)
    }

    /// Return the latest traffic-bearing session's confidence and classifier
    /// reason for an application (and optional category) from the bounded
    /// incremental summary without scanning cold session Parquet files.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn application_classification(
        &self,
        application: &str,
        category: Option<&str>,
    ) -> io::Result<Option<AppClassificationSummary>> {
        let projection = self.projection()?;
        Ok(projection
            .summaries
            .app_classification
            .get(&self.ingest, application, category))
    }

    /// Return deduplicated visible traffic-bearing session groups within
    /// `[window.from_ms, window.to_ms)` (clipped by `sessions_retained_from_ms`)
    /// from in-memory hot sessions and the cold session archive.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or scan coverage is incomplete.
    pub fn recognition_session_groups(
        &self,
        window: TimeWindow,
    ) -> io::Result<Vec<RecognitionSessionGroup>> {
        let summary = self.recognition_session_summary(window)?;
        if summary.recognition_truncated {
            return Err(io::Error::other(format!(
                "recognition summary coverage begins at {}",
                summary.coverage_from
            )));
        }
        Ok(summary.groups)
    }

    /// Summarize the visible portion of the requested recognition window
    /// across hot sessions and the cold session archive.
    ///
    /// # Errors
    /// Returns an error if recovery is required.
    pub fn recognition_session_summary(
        &self,
        window: TimeWindow,
    ) -> io::Result<RecognitionSessionSummary> {
        self.recognition_session_summary_inner(window, None)
    }

    /// Summarize the requested recognition window under an explicit scan
    /// budget.
    ///
    /// Checks the budget deadline every 4096 sessions. When the budget is
    /// exhausted the partially built summary is returned with
    /// `recognition_truncated = true`.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn recognition_session_summary_with_budget(
        &self,
        window: TimeWindow,
        budget: &SessionScanBudget,
    ) -> io::Result<RecognitionSessionSummary> {
        self.recognition_session_summary_inner(window, Some(budget))
    }

    fn recognition_session_summary_inner(
        &self,
        window: TimeWindow,
        budget: Option<&SessionScanBudget>,
    ) -> io::Result<RecognitionSessionSummary> {
        let projection = self.projection()?;
        let retained_from = self.sessions_retained_from_ms()?;
        let effective_from = window.from_ms.max(retained_from);
        let mut summary = RecognitionSessionSummary {
            groups: Vec::new(),
            coverage_from: effective_from.min(window.to_ms).max(0) as u64,
            recognition_truncated: window.from_ms < retained_from,
            deadline_hit: false,
        };
        if effective_from >= window.to_ms {
            return Ok(summary);
        }
        let mut grouped: BTreeMap<
            (ApplicationId, ProtocolId, DomainId, bool, bool, Vec<String>),
            u64,
        > = BTreeMap::new();
        let mut truncated_by_budget = false;
        if budget.is_some_and(|b| b.check_deadline().is_err()) {
            summary.recognition_truncated = true;
            summary.deadline_hit = true;
            return Ok(summary);
        }
        for (index, session) in projection.sessions.values().enumerate() {
            if let Some(budget) = budget {
                if index % 4096 == 0 && budget.check_deadline().is_err() {
                    truncated_by_budget = true;
                    break;
                }
            }
            if !session.has_traffic() {
                continue;
            }
            let ls = last_seen_sort_value(session.fact.last_seen_at_ms);
            if ls < effective_from || ls >= window.to_ms {
                continue;
            }
            let (has_domain_app, has_ndpi_app, unmatched_ndpi) =
                extract_recognition_evidence(&session.attribution.evidence_json);
            *grouped
                .entry((
                    session.fact.application_id,
                    session.fact.protocol_id,
                    session.fact.domain_id,
                    has_domain_app,
                    has_ndpi_app,
                    unmatched_ndpi,
                ))
                .or_default() += 1;
        }
        if let Some(archive) = &self.session_archive
            && let Some(snapshot) = archive.pin_for_query()?
        {
            let mut visited = 0usize;
            let hot_ids: HashSet<&str> = projection
                .sessions
                .values()
                .filter_map(|session| session.cursor_id.as_deref())
                .collect();
            match archive.visit_recognition_rows_in_snapshot(
                &snapshot,
                effective_from,
                window.to_ms,
                &mut |row| {
                    if hot_ids.contains(row.session_id) {
                        return Ok(());
                    }
                    if visited % 4096 == 0 && budget.is_some_and(|b| b.check_deadline().is_err()) {
                        truncated_by_budget = true;
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "query deadline"));
                    }
                    visited += 1;
                    if has_traffic(row.upload_bytes, row.download_bytes, row.packets) {
                        let (has_domain_app, has_ndpi_app, unmatched_ndpi) =
                            extract_recognition_evidence(row.evidence_json);
                        *grouped
                            .entry((
                                ApplicationId(row.application_id),
                                ProtocolId(row.protocol_id),
                                DomainId(row.domain_id),
                                has_domain_app,
                                has_ndpi_app,
                                unmatched_ndpi,
                            ))
                            .or_default() += 1;
                    }
                    Ok(())
                },
            ) {
                Ok(()) => {}
                Err(error) if truncated_by_budget && error.kind() == io::ErrorKind::Interrupted => {
                }
                Err(error) => return Err(error),
            }
        }
        if truncated_by_budget {
            summary.recognition_truncated = true;
            summary.deadline_hit = true;
        }
        summary.groups = grouped
            .into_iter()
            .map(
                |(
                    (
                        application_id,
                        protocol_id,
                        domain_id,
                        has_domain_application_evidence,
                        has_ndpi_application_evidence,
                        unmatched_ndpi,
                    ),
                    count,
                )| RecognitionSessionGroup {
                    application_id,
                    protocol_id,
                    domain_id,
                    has_domain_application_evidence,
                    has_ndpi_application_evidence,
                    unmatched_ndpi,
                    count,
                },
            )
            .collect();
        Ok(summary)
    }

    /// Snapshot hot diagnostics state and pin the immutable cold session archive
    /// so [`DiagnosticsColdScan::execute`] can run all cold Parquet I/O without
    /// holding the outer `TrafficEngine` / `StoreQueries` mutex.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or pinning the cold archive fails.
    pub fn prepare_diagnostics_scan(
        &self,
        unique_window: TimeWindow,
        recog_window: TimeWindow,
        budget: &SessionScanBudget,
    ) -> Result<DiagnosticsColdScan, QueryError> {
        let projection = self.projection()?;
        let retained_from = self.sessions_retained_from_ms()?;

        let eff_unique = TimeWindow {
            from_ms: unique_window.from_ms.max(retained_from),
            ..unique_window
        };
        let hot_unique_count = if eff_unique.from_ms < eff_unique.to_ms {
            count_sessions(eff_unique, projection.sessions.values().map(|s| &s.fact))?
        } else {
            0
        };

        let recog_effective_from = recog_window.from_ms.max(retained_from);
        let mut recog_summary = RecognitionSessionSummary {
            groups: Vec::new(),
            coverage_from: recog_effective_from.min(recog_window.to_ms).max(0) as u64,
            recognition_truncated: recog_window.from_ms < retained_from,
            deadline_hit: false,
        };
        let mut recog_grouped: BTreeMap<RecognitionGroupKey, u64> = BTreeMap::new();
        let mut recog_truncated_by_budget = false;

        if recog_effective_from < recog_window.to_ms {
            if budget.check_deadline().is_err() {
                recog_summary.recognition_truncated = true;
                recog_summary.deadline_hit = true;
                recog_truncated_by_budget = true;
            } else {
                for (index, session) in projection.sessions.values().enumerate() {
                    if index % 4096 == 0 && budget.check_deadline().is_err() {
                        recog_truncated_by_budget = true;
                        break;
                    }
                    if !session.has_traffic() {
                        continue;
                    }
                    let ls = last_seen_sort_value(session.fact.last_seen_at_ms);
                    if ls < recog_effective_from || ls >= recog_window.to_ms {
                        continue;
                    }
                    let (has_domain_app, has_ndpi_app, unmatched_ndpi) =
                        extract_recognition_evidence(&session.attribution.evidence_json);
                    *recog_grouped
                        .entry((
                            session.fact.application_id,
                            session.fact.protocol_id,
                            session.fact.domain_id,
                            has_domain_app,
                            has_ndpi_app,
                            unmatched_ndpi,
                        ))
                        .or_default() += 1;
                }
            }
        }

        let cold = if let Some(archive) = &self.session_archive
            && let Some(snapshot) = archive.pin_for_query()?
            && !snapshot.manifest.entries.is_empty()
        {
            Some((Arc::clone(archive), snapshot))
        } else {
            None
        };

        let mut hot_unique_candidates: Vec<(u64, i64, Arc<str>)> = Vec::new();
        let mut recog_hot_ids: HashSet<Arc<str>> = HashSet::new();
        if cold.is_some() {
            for session in projection.sessions.values() {
                if let Some(id) = session.cursor_id.as_ref() {
                    recog_hot_ids.insert(Arc::clone(id));
                }
                if eff_unique.from_ms < eff_unique.to_ms
                    && session.has_traffic()
                    && let Ok(st) = i64::try_from(session.fact.key.started_at_ms)
                    && Self::hot_session_shadows_cold_window(st, eff_unique)
                {
                    let id = match session.cursor_id.as_ref() {
                        Some(id) => Arc::clone(id),
                        None => Arc::from(session.session_id(&self.ingest)?),
                    };
                    hot_unique_candidates.push((session.fact.key.gateway_id.0, st, id));
                }
            }
        }

        Ok(DiagnosticsColdScan {
            unique_window: eff_unique,
            hot_unique_count,
            hot_unique_candidates,
            recog_window,
            recog_effective_from,
            recog_summary,
            recog_grouped,
            recog_hot_ids,
            recog_truncated_by_budget,
            cold,
        })
    }

    /// Return the organization of the latest traffic-bearing session with known
    /// attribution for each known application. Break timestamp ties by the
    /// lexicographically greatest organization name.
    ///
    /// Reads the bounded incremental [`LatestAppOrg`] summary without scanning
    /// hot or cold sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required.
    pub fn application_organizations(&self) -> io::Result<HashMap<ApplicationId, OrganizationId>> {
        let projection = self.projection()?;
        Ok(projection
            .summaries
            .app_org
            .entries
            .iter()
            .map(|(&app_id, entry)| (app_id, entry.organization_id))
            .collect())
    }

    /// Count distinct identified client IPs per application using current session
    /// last-seen timestamps in the optional half-open window. Cold observations
    /// are read from the session archive with a bounded, generation-keyed cache
    /// that retains the most recent 262,144 observations.
    ///
    /// # Errors
    /// Returns an error if recovery is required.
    pub fn application_client_counts(
        &self,
        window: Option<TimeWindow>,
    ) -> io::Result<HashMap<ApplicationId, u64>> {
        let mut clients = HashMap::<ApplicationId, HashSet<IpAddr>>::new();
        self.visit_app_client_last_seen(window, &mut |entry| {
            clients
                .entry(entry.application_id)
                .or_default()
                .insert(entry.client_ip);
            Ok::<(), io::Error>(())
        })?;
        Ok(clients
            .into_iter()
            .map(|(app, ips)| (app, ips.len() as u64))
            .collect())
    }

    /// Count distinct identified client IPs for one application.
    ///
    /// # Errors
    /// Returns an error if recovery is required.
    pub fn application_client_count(
        &self,
        application: ApplicationId,
        window: Option<TimeWindow>,
    ) -> io::Result<u64> {
        let mut clients = HashSet::new();
        self.visit_app_client_last_seen(window, &mut |entry| {
            if entry.application_id == application {
                clients.insert(entry.client_ip);
            }
            Ok::<(), io::Error>(())
        })?;
        Ok(clients.len() as u64)
    }

    /// Visit application/protocol and device identities for exact last-seen
    /// queries. Callers that combine application IDs can deduplicate devices
    /// after resolving protocol fallbacks.
    ///
    /// # Errors
    /// Returns an error if recovery is required or the visitor fails.
    pub fn visit_application_clients<E: From<io::Error>>(
        &self,
        window: Option<TimeWindow>,
        mut visit: impl FnMut(ApplicationId, ProtocolId, DeviceId) -> Result<(), E>,
    ) -> Result<(), E> {
        self.visit_app_client_last_seen(window, &mut |entry| {
            visit(entry.application_id, entry.protocol_id, entry.device_id)
        })
    }

    fn visit_app_client_last_seen<E: From<io::Error>>(
        &self,
        window: Option<TimeWindow>,
        visit: &mut impl FnMut(&AppClientLastSeen) -> Result<(), E>,
    ) -> Result<(), E> {
        let projection = self.projection().map_err(E::from)?;
        let day_from = projection.traffic.layout.day_from();
        for entry in projection.summaries.app_clients.entries(window, day_from) {
            visit(entry)?;
        }
        let cold = self.app_client_cold().map_err(E::from)?;
        let hot_hashes = hot_session_id_hashes(projection);
        let from = window.map_or(0, |w| w.from_ms).max(day_from).max(0) as u64;
        let to = window.map(|w| (w.to_ms.max(0) as u64).max(from));
        let start = cold.partition_point(|entry| entry.observation.last_seen_at_ms < from);
        let end = to.map_or(cold.len(), |to| {
            cold.partition_point(|entry| entry.observation.last_seen_at_ms < to)
        });
        for entry in &cold[start..end.max(start)] {
            if hot_hashes.contains(&entry.id_hash) {
                continue;
            }
            visit(&entry.observation)?;
        }
        Ok(())
    }

    pub(super) fn merge_app_client_cache(&self, new: Vec<CachedAppClient>) {
        let Some(archive) = self.session_archive.as_ref() else {
            return;
        };
        let Ok(projection) = self.projection() else {
            return;
        };
        let day_from = projection.traffic.layout.day_from();
        let snapshot = match archive.pin_for_query() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::warn!(%error, "cold app-client cache merge could not pin the archive");
                return;
            }
        };
        let (generation, retained_from) = snapshot.as_ref().map_or((0, 0), |snapshot| {
            (
                snapshot.manifest.generation,
                snapshot.manifest.state.sessions_retained_from_ms,
            )
        });
        drop(snapshot);
        let key = ColdAppClientCacheKey {
            generation,
            day_from,
            retained_from,
        };
        let mut cache = self
            .app_client_cold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(cache) = cache.as_mut() else {
            return;
        };
        if cache.key.day_from != day_from {
            return;
        }
        if new.is_empty() && cache.matches_snapshot(key) {
            return;
        }
        let old = std::mem::replace(&mut cache.entries, std::sync::Arc::new(Vec::new()));
        let entries = std::sync::Arc::try_unwrap(old).unwrap_or_else(|entries| (*entries).clone());
        let cutoff = retained_from.max(day_from).max(0) as u64;
        cache.entries = std::sync::Arc::new(merge_cached_app_clients(entries, new, cutoff));
        cache.key = key;
    }

    fn app_client_cold(&self) -> io::Result<std::sync::Arc<Vec<CachedAppClient>>> {
        let projection = self.projection()?;
        let day_from = projection.traffic.layout.day_from();
        let Some(archive) = self.session_archive.as_ref() else {
            return Ok(std::sync::Arc::new(Vec::new()));
        };
        if let crate::cold::manifest::GenerationHint::Known(generation_hint) =
            archive.generation_hint()
        {
            let cache = self
                .app_client_cold
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cache) = cache.as_ref()
                && cache.matches_hint(generation_hint, day_from)
            {
                return Ok(std::sync::Arc::clone(&cache.entries));
            }
        }
        let _build = self
            .app_client_build
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let projection = self.projection()?;
        let day_from = projection.traffic.layout.day_from();
        if let crate::cold::manifest::GenerationHint::Known(generation_hint) =
            archive.generation_hint()
        {
            let cache = self
                .app_client_cold
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cache) = cache.as_ref()
                && cache.matches_hint(generation_hint, day_from)
            {
                return Ok(std::sync::Arc::clone(&cache.entries));
            }
        }
        let snapshot = archive.pin_for_query()?;
        let (generation, retained_from) = snapshot.as_ref().map_or((0, 0), |snapshot| {
            (
                snapshot.manifest.generation,
                snapshot.manifest.state.sessions_retained_from_ms,
            )
        });
        drop(snapshot);
        archive.refresh_generation_hint(generation);
        let key = ColdAppClientCacheKey {
            generation,
            day_from,
            retained_from,
        };
        {
            let cache = self
                .app_client_cold
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cache) = cache.as_ref()
                && cache.matches_snapshot(key)
            {
                return Ok(std::sync::Arc::clone(&cache.entries));
            }
        }
        let from = day_from.max(retained_from).max(0);
        let hot_ids: HashSet<&str> = self
            .projection()?
            .sessions
            .values()
            .filter(|session| session.has_traffic())
            .filter_map(|session| session.cursor_id.as_deref())
            .collect();
        let build_started = std::time::Instant::now();
        let mut collected = std::collections::BinaryHeap::new();
        let (generation, retained_from) =
            archive.visit_app_clients(from, i64::MAX, &hot_ids, &mut |row| {
                if row.device_id == DeviceId::UNIDENTIFIED.0 || row.last_seen_at_ms < from {
                    return Ok(());
                }
                let last_seen_at_ms = u64::try_from(row.last_seen_at_ms).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "negative session last_seen")
                })?;
                let item = (
                    AppClientLastSeen {
                        last_seen_at_ms,
                        application_id: ApplicationId(row.application_id),
                        protocol_id: ProtocolId(row.protocol_id),
                        client_ip: crate::cold::bytes_to_ip(row.ip_version, row.client_ip)?,
                        device_id: DeviceId(row.device_id),
                    },
                    crate::cold::xxh3::xxh3_64(row.session_id.as_bytes()),
                );
                if collected.len() < MAX_COLD_APP_CLIENT_LAST_SEEN {
                    collected.push(std::cmp::Reverse(item));
                } else if collected
                    .peek()
                    .is_some_and(|std::cmp::Reverse(top)| item > *top)
                {
                    collected.pop();
                    collected.push(std::cmp::Reverse(item));
                }
                Ok(())
            })?;
        let collected = collected
            .into_iter()
            .map(|std::cmp::Reverse(value)| value)
            .collect();
        let mut entries = cap_cold_app_clients(collected);
        entries.shrink_to_fit();
        let entries = std::sync::Arc::new(entries);
        let mut cache = self
            .app_client_cold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *cache = Some(AppClientColdCache {
            key: ColdAppClientCacheKey {
                generation,
                day_from,
                retained_from,
            },
            entries: std::sync::Arc::clone(&entries),
        });
        tracing::info!(
            generation,
            entries = entries.len(),
            elapsed_ms = build_started.elapsed().as_millis() as u64,
            "cold app-client cache rebuilt"
        );
        #[cfg(test)]
        self.app_client_rebuilds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(entries)
    }

    /// Aggregate unique traffic-bearing session counts, exact `last_seen_at_ms`,
    /// and distinct identified clients by organization using the bounded
    /// incremental summary (without scanning cold session Parquet files).
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or a timestamp overflows `i64`.
    pub fn organization_session_stats(
        &self,
    ) -> io::Result<HashMap<OrganizationId, FlowGroupSessionStats>> {
        let projection = self.projection()?;
        let unknown = OrganizationId(
            self.ingest
                .dictionary_id(Organization, "unknown")
                .unwrap_or(0),
        );
        projection.summaries.org_stats.to_stats_map(|raw| {
            if raw == 0 && unknown.0 != 0 {
                unknown
            } else {
                OrganizationId(raw)
            }
        })
    }

    /// Aggregate unique traffic-bearing session counts and exact `last_seen_at_ms`
    /// by protocol using the bounded incremental summary (without scanning cold
    /// session Parquet files).
    ///
    /// # Errors
    ///
    /// Returns an error if recovery is required or a timestamp overflows `i64`.
    pub fn protocol_session_stats(&self) -> io::Result<HashMap<ProtocolId, FlowGroupSessionStats>> {
        let projection = self.projection()?;
        let unknown = ProtocolId(self.ingest.dictionary_id(Protocol, "unknown").unwrap_or(0));
        projection.summaries.proto_stats.to_stats_map(|raw| {
            if raw == 0 && unknown.0 != 0 {
                unknown
            } else {
                ProtocolId(raw)
            }
        })
    }

    /// Return all-history representative domain, representative application, and
    /// deduplicated client count for each requested destination IP from the
    /// bounded incremental [`LatestDestinationMeta`] summary (without scanning
    /// hot or cold sessions).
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
            let meta = projection
                .summaries
                .dest_meta
                .entries
                .get(&ip)
                .map(|entry| DestinationMetadata {
                    domain: entry.best_domain.as_ref().map(|(_, dom)| dom.clone()),
                    client_count: entry.clients.len() as u64,
                    application: entry
                        .best_app
                        .and_then(|(_, app_id)| self.ingest.resolve(Application, app_id.0))
                        .filter(|app| !app.is_empty() && *app != "unknown")
                        .map(str::to_owned),
                })
                .unwrap_or_default();
            result.insert(ip, meta);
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
}

pub(super) type LastSeenKey = (i64, Option<Arc<str>>);

pub(super) fn last_seen_sort_value(last_seen: u64) -> i64 {
    i64::try_from(last_seen).unwrap_or(i64::MAX)
}

#[inline]
pub(super) fn query_time_key(last_seen: i64, descending: bool) -> i64 {
    if descending { !last_seen } else { last_seen }
}

pub(super) fn hot_last_seen_iter<'a>(
    index: &'a BTreeMap<LastSeenKey, FlowSessionKey>,
    from: i64,
    to: Option<i64>,
    effective_cursor: Option<(i64, &str)>,
    descending: bool,
) -> Box<dyn Iterator<Item = (&'a LastSeenKey, &'a FlowSessionKey)> + 'a> {
    let lower = Included((from, None));
    let upper = to.map_or(Unbounded, |time| Excluded((time, None)));
    if descending {
        let mut hot_cursor = effective_cursor.map(|(time, id)| (time, Some(Arc::from(id))));
        let mut group_end = hot_cursor
            .as_ref()
            .map_or(upper, |(time, _)| Excluded((*time, None)));
        Box::new(
            std::iter::from_fn(move || {
                if let Some((time, id)) = hot_cursor.take() {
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
        let start =
            effective_cursor.map_or(lower, |(time, id)| Excluded((time, Some(Arc::from(id)))));
        Box::new(index.range((start, upper)))
    }
}

pub(super) fn cold_group_lower_bound(
    plan: &ColdRowGroupPlan,
    cold_from: i64,
    to: Option<i64>,
    effective_cursor: Option<(i64, &str)>,
    descending: bool,
) -> (i64, String) {
    if descending {
        let max_window = to.map_or(i64::MAX, |t| t.saturating_sub(1));
        let max_cursor = effective_cursor.map_or(i64::MAX, |(t, _)| t);
        let max_ls = plan.max_last_seen_ms.min(max_window).min(max_cursor);
        let id = effective_cursor
            .filter(|(t, _)| *t == max_ls)
            .map_or_else(String::new, |(_, cid)| cid.to_owned());
        (query_time_key(max_ls, true), id)
    } else {
        let min_cursor = effective_cursor.map_or(i64::MIN, |(t, _)| t);
        let min_ls = plan.min_last_seen_ms.max(cold_from).max(min_cursor);
        let id = effective_cursor
            .filter(|(t, _)| *t == min_ls)
            .map_or_else(String::new, |(_, cid)| cid.to_owned());
        (query_time_key(min_ls, false), id)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cold_row_matches(
    last_seen_ms: i64,
    session_id: &str,
    key: &FlowSessionKey,
    part_seq: u64,
    cold_from: i64,
    to: Option<i64>,
    effective_cursor_key: Option<(i64, &str)>,
    superseded_sessions: &BTreeMap<String, u64>,
    projection: &Projection,
    descending: bool,
) -> bool {
    if last_seen_ms < cold_from || to.is_some_and(|t| last_seen_ms >= t) {
        return false;
    }
    if superseded_sessions
        .get(session_id)
        .is_some_and(|&min_seq| part_seq < min_seq)
    {
        return false;
    }
    if projection
        .sessions
        .get(key)
        .is_some_and(Session::has_traffic)
    {
        return false;
    }
    if let Some((cursor_tk, cursor_id)) = effective_cursor_key {
        let tk = query_time_key(last_seen_ms, descending);
        if (tk, session_id) <= (cursor_tk, cursor_id) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cold_filtered_row_matches(
    item: &FilteredColdMatch,
    part_seq: u64,
    cold_from: i64,
    to: Option<i64>,
    effective_cursor_key: Option<(i64, &str)>,
    superseded_sessions: &BTreeMap<String, u64>,
    hot_ids: &HashSet<&str>,
    descending: bool,
    filter: SessionPageFilter,
) -> bool {
    if item.last_seen_at_ms < cold_from || to.is_some_and(|t| item.last_seen_at_ms >= t) {
        return false;
    }
    if !filter.matches_ids(item.application_id, item.protocol_id, item.category_id) {
        return false;
    }
    if superseded_sessions
        .get(item.session_id.as_str())
        .is_some_and(|&min_seq| part_seq < min_seq)
    {
        return false;
    }
    if hot_ids.contains(item.session_id.as_str()) {
        return false;
    }
    if let Some((cursor_tk, cursor_id)) = effective_cursor_key {
        let tk = query_time_key(item.last_seen_at_ms, descending);
        if (tk, item.session_id.as_str()) <= (cursor_tk, cursor_id) {
            return false;
        }
    }
    true
}

pub(super) fn visible_cold_session_row(
    row: &ColdSessionRow,
    part_seq: u64,
    hot_ids: &HashSet<&str>,
    superseded_sessions: &BTreeMap<String, u64>,
) -> bool {
    !hot_ids.contains(row.session_id.as_str())
        && superseded_sessions
            .get(&row.session_id)
            .is_none_or(|&seq| part_seq >= seq)
        && has_traffic(row.upload_bytes, row.download_bytes, row.packets)
}

pub(super) enum ColdGroupReader {
    Full(ColdRowGroupRowIter),
    Filtered(FilteredColdRowGroupIter),
}

pub(super) struct ColdGroupState {
    pub(super) plan: ColdRowGroupPlan,
    pub(super) reader: Option<ColdGroupReader>,
    pub(super) buffer: VecDeque<(i64, String, OwnedSessionRecord)>,
    pub(super) exhausted: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SessionMergeKind {
    Hot { key: FlowSessionKey },
    ColdUndecoded { rg_idx_in_vec: usize },
    ColdDecoded { rg_idx_in_vec: usize, seq: u64 },
}

#[derive(Eq, PartialEq)]
pub(super) struct SessionMergeEntry {
    pub(super) time_key: i64,
    pub(super) id: String,
    pub(super) rank: u8,
    pub(super) rev_seq: u64,
    pub(super) kind: SessionMergeKind,
}

impl Ord for SessionMergeEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .time_key
            .cmp(&self.time_key)
            .then_with(|| other.id.cmp(&self.id))
            .then_with(|| other.rank.cmp(&self.rank))
            .then_with(|| other.rev_seq.cmp(&self.rev_seq))
    }
}

impl PartialOrd for SessionMergeEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn merge_cached_app_clients(
    mut entries: Vec<CachedAppClient>,
    new: Vec<CachedAppClient>,
    cutoff: u64,
) -> Vec<CachedAppClient> {
    if !new.is_empty() {
        let replaced: HashSet<u64> = new.iter().map(|entry| entry.id_hash).collect();
        entries.retain(|entry| !replaced.contains(&entry.id_hash));
        let overflow = entries
            .len()
            .saturating_add(new.len())
            .saturating_sub(MAX_COLD_APP_CLIENT_LAST_SEEN);
        if overflow > 0 {
            entries.drain(0..overflow.min(entries.len()));
        }
        entries.extend(new);
    }
    let first_retained =
        entries.partition_point(|entry| entry.observation.last_seen_at_ms < cutoff);
    if first_retained > 0 {
        entries.drain(0..first_retained);
    }
    entries.sort_unstable_by(|left, right| {
        left.observation
            .cmp(&right.observation)
            .then_with(|| left.id_hash.cmp(&right.id_hash))
    });
    if entries.len() > MAX_COLD_APP_CLIENT_LAST_SEEN {
        let drop = entries.len() - MAX_COLD_APP_CLIENT_LAST_SEEN;
        entries.drain(0..drop);
    }
    entries
}

fn hot_session_id_hashes(projection: &Projection) -> HashSet<u64> {
    projection
        .sessions
        .values()
        .filter(|session| session.has_traffic())
        .filter_map(|session| session.cursor_id.as_deref())
        .map(|id| crate::cold::xxh3::xxh3_64(id.as_bytes()))
        .collect()
}

fn cap_cold_app_clients(mut collected: Vec<(AppClientLastSeen, u64)>) -> Vec<CachedAppClient> {
    collected
        .sort_unstable_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    if collected.len() > MAX_COLD_APP_CLIENT_LAST_SEEN {
        let drop = collected.len() - MAX_COLD_APP_CLIENT_LAST_SEEN;
        collected.drain(0..drop);
    }
    collected
        .into_iter()
        .map(|(observation, id_hash)| CachedAppClient {
            observation,
            id_hash,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(last_seen_at_ms: u64, device: u64) -> AppClientLastSeen {
        AppClientLastSeen {
            last_seen_at_ms,
            application_id: ApplicationId(1),
            protocol_id: ProtocolId(1),
            client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            device_id: DeviceId(device),
        }
    }

    #[test]
    fn merge_replaces_by_hash_prunes_and_sorts() {
        let entry = |last_seen, id_hash| CachedAppClient {
            observation: observation(last_seen, 1),
            id_hash,
        };
        let merged = merge_cached_app_clients(
            vec![entry(100, 1), entry(200, 2), entry(300, 3)],
            vec![entry(250, 2), entry(400, 4)],
            150,
        );
        assert_eq!(
            merged
                .iter()
                .map(|entry| (entry.observation.last_seen_at_ms, entry.id_hash))
                .collect::<Vec<_>>(),
            vec![(250, 2), (300, 3), (400, 4)]
        );
    }

    #[test]
    fn cold_app_client_cap_keeps_newest_rows_with_deterministic_ties() {
        let total = MAX_COLD_APP_CLIENT_LAST_SEEN + 5_000;
        let mut collected = Vec::with_capacity(total);
        for index in 0..total {
            collected.push((
                observation((index / 1_000) as u64, (index % 7 + 1) as u64),
                index as u64,
            ));
        }
        collected.reverse();
        let capped = cap_cold_app_clients(collected);
        assert_eq!(capped.len(), MAX_COLD_APP_CLIENT_LAST_SEEN);
        let first = capped.first().unwrap().observation.last_seen_at_ms;
        let expected_first = (total - MAX_COLD_APP_CLIENT_LAST_SEEN) as u64 / 1_000;
        assert!(first >= expected_first);
        assert!(
            capped
                .windows(2)
                .all(|pair| pair[0].observation <= pair[1].observation)
        );
        let resident = std::mem::size_of::<CachedAppClient>() * MAX_COLD_APP_CLIENT_LAST_SEEN;
        assert!(
            resident <= 16 * 1024 * 1024,
            "cold app-client cache must stay within 20 MiB, got {resident} bytes"
        );
    }
}
