use super::*;

// Correlate INFO phase records with external cgroup sampling. Example on pve-dev:
// while :; do printf '%s ' "$(date +%s.%N)"; cat /sys/fs/cgroup/<controller>/memory.current; cat /sys/fs/cgroup/<controller>/memory.stat; sleep 0.05; done
static MAINTENANCE_TICK_ID: AtomicU64 = AtomicU64::new(1);

impl TrafficEngine {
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
        self.maintain_retention_detailed(now_ms, policy, flow_sessions_days)
            .map_err(|err| err.error)
    }

    /// Returns whether the most recent retention failure requires preserving the policy.
    #[must_use]
    pub fn last_retention_error_was_post_commit(&self) -> bool {
        self.last_retention_post_commit_failure
    }

    /// Apply traffic and flow-session retention while distinguishing pre-commit
    /// failures (safe to roll back external policy state) from post-commit
    /// failures (a publication is visible or its status requires recovery).
    ///
    /// # Errors
    ///
    /// Returns [`MaintainRetentionError`] indicating whether the failure happened
    /// before publication or after the commit boundary. The engine retains a
    /// projection so it can keep serving queries and retry trailing maintenance.
    pub fn maintain_retention_detailed(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
    ) -> Result<(), MaintainRetentionError> {
        let policy_days = [
            policy.minute_days,
            policy.hour_days,
            policy.day_days,
            flow_sessions_days,
        ];
        let continuing = self.retention_continuation_policy == Some(policy_days);
        let result = self.maintain_retention_inner(now_ms, policy, flow_sessions_days, continuing);
        self.last_retention_post_commit_failure = result
            .as_ref()
            .is_err_and(|error| error.stage == RetentionCommitStage::PostCommit);
        if self.last_retention_post_commit_failure {
            self.retention_continuation_policy = Some(policy_days);
        } else if result.is_ok() {
            self.retention_continuation_policy = None;
        }
        if result.is_ok() {
            let pending = std::mem::take(&mut self.pending_app_client_observations);
            self.merge_app_client_cache(pending);
        } else {
            self.pending_app_client_observations.clear();
        }
        result
    }

    fn maintain_retention_inner(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
        continuing: bool,
    ) -> Result<(), MaintainRetentionError> {
        let tick_id = MAINTENANCE_TICK_ID.fetch_add(1, Ordering::Relaxed);
        let post_commit = |error| MaintainRetentionError {
            stage: RetentionCommitStage::PostCommit,
            error,
        };
        let before_publication = |error| {
            if continuing {
                post_commit(error)
            } else {
                MaintainRetentionError {
                    stage: RetentionCommitStage::PreCommit,
                    error,
                }
            }
        };

        self.recover_admission_checkpoint()
            .map_err(before_publication)?;
        let current = self
            .projection()
            .map_err(before_publication)?
            .traffic
            .layout;
        let layout = current
            .advance(now_ms, policy)
            .map_err(before_publication)?;
        let cool_before = i64::try_from(now_ms)
            .map_err(invalid)
            .map_err(before_publication)?
            .saturating_sub(CONTRIBUTION_COOLING_WINDOW_MS);
        let (_, cold_limit, temp_limit) = self.budget_limits().map_err(before_publication)?;
        let mut reservation = self
            .disk_write_reservation(cold_limit, temp_limit)
            .map_err(before_publication)?;
        let stage_started = Instant::now();
        let disk_estimate = self
            .checkpoint_disk_output(layout, Some(cool_before))
            .map_err(before_publication)?;
        reservation
            .reserve(disk_estimate)
            .map_err(before_publication)?;
        tracing::info!(target: "netqmon::maintenance", tick_id, stage = "disk_estimate", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = disk_estimate, executed = true, "maintenance stage complete");

        let pre_session_retained_from_ms = self
            .sessions_retained_from_ms()
            .map_err(before_publication)?;
        let pre_session_generation = self
            .session_archive
            .as_ref()
            .map(|archive| archive.store().current_generation())
            .transpose()
            .map_err(before_publication)?
            .flatten();
        // Commit point for session retention shrink: publish the sessions
        // manifest (and advance `sessions_retained_from_ms`) before evicting
        // projection sessions and publishing the traffic checkpoint.
        let stage_started = Instant::now();
        let archived_candidates = match self.maintain_session_archive(
            now_ms,
            cool_before,
            flow_sessions_days,
            reservation,
        ) {
            Ok(candidates) => candidates,
            Err(error) => {
                if crate::manifest::was_renamed(self.archive.directory(), &error) {
                    self.pending_retention_manifest_sync = true;
                    return Err(post_commit(error));
                }
                if let Some(archive) = &self.session_archive {
                    match archive.pin_for_query() {
                        Ok(snapshot) => {
                            let generation = snapshot.as_ref().map(|snap| snap.generation());
                            self.sessions_retained_from_ms =
                                Some(snapshot.map_or(0, |snap| {
                                    snap.manifest.state.sessions_retained_from_ms
                                }));
                            if generation != pre_session_generation {
                                self.pending_retention_session_recovery = true;
                                self.pending_retention_checkpoint = true;
                                return Err(post_commit(error));
                            }
                        }
                        Err(read_error) => {
                            tracing::warn!(%error, "could not confirm failed session publication");
                            self.sessions_retained_from_ms = None;
                            self.pending_retention_session_recovery = true;
                            self.pending_retention_checkpoint = true;
                            return Err(post_commit(read_error));
                        }
                    }
                }
                return Err(before_publication(error));
            }
        };
        tracing::info!(target: "netqmon::maintenance", tick_id, stage = "session_archive_cow", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = archived_candidates.len(), output_rows = archived_candidates.len(), estimated_bytes = 0u64, executed = true, "maintenance stage complete");

        let post_session_retained_from_ms = self.sessions_retained_from_ms().map_err(|error| {
            self.pending_retention_session_recovery = true;
            post_commit(error)
        })?;
        let mut committed = post_session_retained_from_ms > pre_session_retained_from_ms;
        let archived_set: HashSet<FlowSessionKey> = archived_candidates.iter().copied().collect();
        let hot_evict_enabled = self.hot_session_evict_enabled();
        let mut projection = self.projection.take().expect("validated projection");
        let doomed = projection.sessions_to_evict(now_ms, flow_sessions_days);
        let mut backup = self
            .session_archive
            .is_none()
            .then(|| RetentionProjectionBackup::new(&projection, &doomed));

        let step_result: Result<(), MaintainRetentionError> = (|| {
            let wrap_err = |committed: bool, error| {
                if committed {
                    post_commit(error)
                } else {
                    before_publication(error)
                }
            };

            if !archived_set.is_empty() {
                projection.has_archived_sessions = true;
            }
            let evicted = !doomed.is_empty();
            let cold_app_clients =
                projection.evict_sessions(&self.ingest, doomed, &archived_set, backup.as_mut());
            self.pending_app_client_observations
                .extend(cold_app_clients);
            if flow_sessions_days != 0 {
                let cutoff = now_ms.saturating_sub(u64::from(flow_sessions_days) * 86_400_000);
                projection.prune_summaries_before(&self.ingest, cutoff);
            }
            let stage_started = Instant::now();
            projection
                .refresh_app_classification(&self.ingest, self.session_archive.as_ref())
                .map_err(|error| wrap_err(committed, error))?;
            tracing::info!(target: "netqmon::maintenance", tick_id, stage = "app_classification_refresh", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
            let mut referenced_policy_flows = HashSet::new();
            for session in projection.sessions.values() {
                if let Some(policy) = session.fact.policy_flow {
                    referenced_policy_flows.insert(policy.flow_id.0);
                }
            }
            // A pinned archive generation can still resolve dictionary IDs, so
            // defer tombstoning until every generation is unpinned.
            let mut contrib_unpinned = false;
            self.contrib_archive
                .store()
                .with_unpinned_generations(|_| {
                    contrib_unpinned = true;
                    Ok(())
                })
                .map_err(|error| wrap_err(committed, error))?;
            let mut session_unpinned = self.session_archive.is_none();
            if let Some(archive) = self.session_archive.as_ref() {
                archive
                    .store()
                    .with_unpinned_generations(|_| {
                        session_unpinned = true;
                        Ok(())
                    })
                    .map_err(|error| wrap_err(committed, error))?;
            }
            if contrib_unpinned && session_unpinned {
                {
                    let mut mark = |refs: &ColdDictRefs| {
                        referenced_policy_flows.extend(refs.policy_flow_ids.iter().copied());
                    };
                    self.contrib_archive
                        .visit_dict_refs(&mut mark)
                        .map_err(|error| wrap_err(committed, error))?;
                    if let Some(archive) = self.session_archive.as_ref() {
                        archive
                            .visit_dict_refs(&mut mark)
                            .map_err(|error| wrap_err(committed, error))?;
                    }
                }
                self.ingest
                    .prune_policy_flows(|id| referenced_policy_flows.contains(&id))
                    .map_err(|error| wrap_err(committed, error))?;
            }
            let hot_evict_keys: HashSet<FlowSessionKey> = if hot_evict_enabled {
                archived_candidates
                    .into_iter()
                    .filter(|key| projection.is_hot_evict_eligible(*key, cool_before))
                    .collect()
            } else {
                HashSet::new()
            };
            let hot_evicted = !hot_evict_keys.is_empty();
            // Minute insights retain a bounded 24-hour hot window; older trends
            // require the P2-3 cold tier.
            let insight_evicted = projection
                .insights
                .evict_before((now_ms as i64).saturating_sub(24 * 60 * 60 * 1_000))
                .rows
                > 0;
            let has_coolable = cold_contrib_enabled()
                && projection.has_coolable_contributions(layout.day_from(), cool_before);
            let contrib_retention_changed = self
                .contrib_archive
                .pin_for_query()
                .map_err(|e| wrap_err(committed, e))?
                .is_some_and(|snap| layout.day_from() > snap.manifest.state.retained_from_ms);
            // Policy-flow removals are made durable by the dictionary tombstone
            // sidecar, so eviction alone no longer needs a full journal rotation.
            #[cfg(any(test, feature = "test-support"))]
            let force_rotate = std::mem::take(&mut self.test_force_rotate_once);
            #[cfg(not(any(test, feature = "test-support")))]
            let force_rotate = false;
            let rotate_needed =
                self.pending_retention_rotate || self.ingest.needs_rotation() || force_rotate;
            // A failed rotation leaves the old segment writable. Checkpoint any
            // newly acknowledged tail before retrying with the current layout.
            let checkpoint_needed = self.pending_retention_checkpoint
                || self.ingest.needs_rotation()
                || evicted
                || layout != current
                || insight_evicted
                || has_coolable
                || contrib_retention_changed
                || hot_evicted
                || (self.pending_retention_rotate
                    && self.ingest.acknowledged_through()
                        > Self::checkpoint_through(&self.archive)
                            .map_err(|error| wrap_err(committed, error))?);
            // Coalesce projection checkpoints when explicitly configured. The
            // journal tail keeps the projection recoverable between checkpoints.
            // A checkpoint forced by an already-committed retention step stays
            // immediate: deferring it leaves freshly COW-written session rows
            // invisible to `lookup_in_snapshot` until the archive state rolls,
            // so each tick re-archives the same sessions.
            let checkpoint_interval = projection_checkpoint_interval_ms();
            let checkpoint_due = checkpoint_interval == 0
                || self
                    .last_projection_checkpoint_ms
                    .is_none_or(|last| now_ms.saturating_sub(last) >= checkpoint_interval)
                || committed
                || layout != current
                || rotate_needed
                || self.pending_retention_checkpoint
                || self.pending_retention_rotate;
            if checkpoint_needed && !checkpoint_due {
                tracing::debug!(
                    target: "netqmon::maintenance",
                    tick_id,
                    "projection checkpoint deferred by interval"
                );
            }
            let checkpoint_needed = checkpoint_needed && checkpoint_due;

            if checkpoint_needed {
                let stage_started = Instant::now();
                let pre_checkpoint = self
                    .archive
                    .snapshot()
                    .map_err(|e| wrap_err(committed, e))?
                    .and_then(|snapshot| snapshot.checkpoint());
                self.pending_admission_checkpoint = Some(AdmissionCheckpoint {
                    previous: pre_checkpoint,
                    cutoff: cool_before,
                    evicted_sessions: Vec::new(),
                });
                let publication = Self::publish_checkpoint_with_excluded_sessions(
                    &self.archive,
                    &self.contrib_archive,
                    &self.ingest,
                    &mut projection,
                    layout,
                    Some(cool_before),
                    &hot_evict_keys,
                );
                if let Err(error) = &publication {
                    if !crate::manifest::was_renamed(self.archive.directory(), error) {
                        self.pending_retention_checkpoint = true;
                        if committed && rotate_needed {
                            self.pending_retention_rotate = true;
                        }
                        return publication.map_err(|error| wrap_err(committed, error));
                    }
                    self.pending_retention_manifest_sync = true;
                    let effective_cool_before = cold_contrib_enabled().then_some(cool_before);
                    projection.prune_contributions(layout.day_from(), effective_cool_before);
                    projection.uncheckpointed_session_recalls = false;
                }
                self.pending_admission_checkpoint = None;
                committed = true;
                self.pending_retention_checkpoint = false;
                self.last_projection_checkpoint_ms = Some(now_ms);
                projection.traffic.layout = layout;
                projection.traffic.unload_archive();
                for key in &hot_evict_keys {
                    if let Some(session) = projection.sessions.get(key)
                        && let Some(entry) = Projection::cached_app_client_entry(session)
                    {
                        self.pending_app_client_observations.push(entry);
                    }
                    projection.evict_hot_session_to_cold(*key);
                }
                self.pending_retention_rotate |= rotate_needed;
                publication.map_err(post_commit)?;
                tracing::info!(target: "netqmon::maintenance", tick_id, stage = "projection_checkpoint_write", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = disk_estimate, executed = true, "maintenance stage complete");
            }

            if rotate_needed {
                let stage_started = Instant::now();
                self.pending_retention_rotate = true;
                Self::rotate(
                    &self.archive,
                    &self.contrib_archive,
                    self.session_archive.as_ref(),
                    &mut self.ingest,
                    &projection,
                )
                .map_err(|e| wrap_err(committed, e))?;
                tracing::info!(target: "netqmon::maintenance", tick_id, stage = "rotate_dictionary_build", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
            }
            let stage_started = Instant::now();
            Self::reclaim(
                &self.archive,
                &self.contrib_archive,
                self.session_archive.as_ref(),
                &self.ingest,
            )
            .map_err(|error| wrap_err(committed, error))?;
            tracing::info!(target: "netqmon::maintenance", tick_id, stage = "reclaim", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
            self.pending_retention_rotate = false;
            Ok(())
        })();

        if step_result.is_err()
            && !committed
            && let Some(backup) = backup
        {
            backup.restore(&mut projection);
        }
        self.projection = Some(projection);
        step_result
    }

    pub(super) fn maintain_session_archive(
        &mut self,
        now_ms: u64,
        cool_before: i64,
        flow_sessions_days: u32,
        reservation: DiskWriteReservation,
    ) -> io::Result<Vec<FlowSessionKey>> {
        let result = self.maintain_session_archive_inner(
            now_ms,
            cool_before,
            flow_sessions_days,
            reservation,
        );
        if let Err(error) = &result {
            if error.kind() != ErrorKind::StorageFull || error.raw_os_error().is_some() {
                // Interrupted I/O can leave unreferenced sealed files. Clear
                // those before a retry with a different eligible session set.
                match SessionArchive::open(self.ingest.directory()) {
                    Ok((archive, manifest)) => {
                        self.sessions_retained_from_ms = Some(
                            manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms),
                        );
                        self.session_archive = Some(archive);
                    }
                    Err(recovery_error) => {
                        tracing::warn!(%recovery_error, "cold session archive recovery failed")
                    }
                }
            } else if self.sessions_retained_from_ms.is_none()
                && let Some(archive) = &self.session_archive
                && let Ok(snapshot) = archive.pin_for_query()
            {
                self.sessions_retained_from_ms = Some(snapshot.map_or(0, |manifest| {
                    manifest.manifest.state.sessions_retained_from_ms
                }));
            }
        }
        result.map_err(|error| {
            if error.kind() == ErrorKind::StorageFull && error.raw_os_error().is_some() {
                capacity_exhausted("filesystem free space")
            } else {
                error
            }
        })
    }

    fn maintain_session_archive_inner(
        &mut self,
        now_ms: u64,
        cool_before: i64,
        flow_sessions_days: u32,
        mut reservation: DiskWriteReservation,
    ) -> io::Result<Vec<FlowSessionKey>> {
        let Some(archive) = &self.session_archive else {
            return Ok(Vec::new());
        };
        let snapshot = archive.pin_for_query()?;
        let mut state = snapshot
            .as_ref()
            .map(|pin| pin.manifest.state)
            .unwrap_or_default();
        let previous_cutoff = state.sessions_retained_from_ms;
        if flow_sessions_days != 0 {
            let cutoff =
                i64::try_from(now_ms.saturating_sub(u64::from(flow_sessions_days) * 86_400_000))
                    .map_err(invalid)?;
            state.sessions_retained_from_ms = previous_cutoff.max(cutoff);
        }

        let mut rows = Vec::new();
        let mut archived_candidates = Vec::new();
        for (&key, session) in &self.projection()?.sessions {
            let Some(session_id) = session.cursor_id.as_deref() else {
                continue;
            };
            let last_seen = last_seen_sort_value(session.fact.last_seen_at_ms);
            // Only unended sessions are in the active policy-flow index.
            if session.fact.ended_at_ms.is_none() || last_seen < state.sessions_retained_from_ms {
                continue;
            }
            let existing = snapshot
                .as_ref()
                .map(|pin| {
                    SessionArchive::lookup_in_snapshot(
                        archive.directory(),
                        archive.store(),
                        pin,
                        session_id,
                    )
                })
                .transpose()?
                .flatten();
            let needs_archive = match &existing {
                Some(row) => row.revision < session.fact.revision,
                None => {
                    last_seen < cool_before
                        && session
                            .recent_evidence_at_ms
                            .is_none_or(|at| at < cool_before)
                }
            };
            if needs_archive {
                rows.push(cold_session_row(session)?);
                archived_candidates.push(key);
            } else if existing.is_some() {
                archived_candidates.push(key);
            }
        }
        let writes_sessions = !rows.is_empty() || state.sessions_retained_from_ms > previous_cutoff;
        let projection = self.projection()?;
        let recalls = projection.uncheckpointed_session_recalls;
        if !writes_sessions && !recalls {
            return Ok(archived_candidates);
        }
        let layout = projection.traffic.layout;
        let recall_bytes = if recalls {
            self.checkpoint_disk_output(layout, None)?
        } else {
            0
        };
        reservation.reserve(recall_bytes)?;

        // Replay needs the old cold row until the hot recall is checkpointed.
        // Defer that checkpoint until the replacement has cleared admission.
        let mut checkpoint_recalls = || {
            if recalls {
                let projection = self.projection.as_mut().expect("validated projection");
                Self::publish_checkpoint(
                    &self.archive,
                    &self.contrib_archive,
                    &self.ingest,
                    projection,
                    layout,
                    None,
                )?;
                projection.traffic.unload_archive();
            }
            Ok(())
        };
        if writes_sessions {
            let generation = snapshot.map(|pin| pin.generation());
            state.through = self.ingest.acknowledged_through().or(state.through);
            self.sessions_retained_from_ms = None;
            archive.cow_replace_reserved(
                generation,
                &rows,
                &BTreeSet::new(),
                state,
                |bytes| reservation.reserve(bytes),
                checkpoint_recalls,
            )?;
            self.sessions_retained_from_ms = Some(state.sessions_retained_from_ms);
        } else {
            checkpoint_recalls()?;
        }
        Ok(archived_candidates)
    }

    /// Merge a bounded pair of contiguous sealed parts in one tier.
    /// Returns false when no eligible pair exists.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` when the current generation is pinned, or an
    /// error if the archive cannot be read, published, or reclaimed.
    pub fn compact_archive(&mut self) -> io::Result<bool> {
        self.recover_admission_checkpoint()?;
        self.projection()?;
        let (_, cold_limit, temp_limit) = self.budget_limits()?;
        let mut reservation = self.disk_write_reservation(cold_limit, temp_limit)?;
        self.archive
            .compact_with(|bytes| reservation.reserve(bytes))
    }

    /// Merges the multi-part / COW-delta session partitions of one hour.
    ///
    /// Session admission writes a new Parquet part for the current hour each
    /// time it archives a batch, so without this pass an hour accumulates
    /// dozens of parts and long-window session queries eventually exceed the
    /// part budget. One hour bucket is merged per call; maintenance runs it
    /// every tick so the archive stays near one part per hour.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while a generation is pinned, or an archive error.
    /// Merge bounded contribution-archive partitions. This archive is read by
    /// insight and rollup queries; leaving it at one part per ingest hour makes
    /// every query reopen hundreds of Parquet files.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while a generation is pinned, or an archive error.
    pub fn compact_contrib(&mut self) -> io::Result<bool> {
        self.contrib_archive.compact()
    }

    pub fn compact_sessions(&mut self) -> io::Result<bool> {
        let changed = match &self.session_archive {
            Some(archive) => archive.compact(),
            None => Ok(false),
        }?;
        if changed {
            // Compaction publishes a new generation without changing which
            // observations are visible; advance the cache metadata instead of
            // forcing the next query to rescan.
            self.merge_app_client_cache(Vec::new());
        }
        Ok(changed)
    }
}
