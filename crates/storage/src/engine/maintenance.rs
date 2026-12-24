use super::*;

static MAINTENANCE_TICK_ID: AtomicU64 = AtomicU64::new(1);

/// Test-only crash injection for the archive/eviction publication order.
#[cfg(test)]
fn test_crash_point(point: &str) {
    if std::env::var("NQM_TEST_CRASH_AT").as_deref() == Ok(point) {
        std::process::abort();
    }
}

#[cfg(not(test))]
fn test_crash_point(_point: &str) {}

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
    /// Apply retention and checkpoint maintenance while returning retired-file
    /// reclamation work as a [`DeferredReclaim`] so the caller can drop the
    /// engine lock before unlinking old files and running directory `fsync`s.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if retention maintenance or checkpointing fails.
    pub fn maintain_retention_with_deferred_reclaim(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
    ) -> io::Result<Option<DeferredReclaim>> {
        self.maintain_retention_core(now_ms, policy, flow_sessions_days, true)
            .map_err(|err| err.error)
    }

    pub fn maintain_retention_detailed(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
    ) -> Result<(), MaintainRetentionError> {
        self.maintain_retention_core(now_ms, policy, flow_sessions_days, false)
            .map(|_| ())
    }

    fn maintain_retention_core(
        &mut self,
        now_ms: u64,
        policy: TrafficRetention,
        flow_sessions_days: u32,
        defer_reclaim: bool,
    ) -> Result<Option<DeferredReclaim>, MaintainRetentionError> {
        let policy_days = [
            policy.minute_days,
            policy.hour_days,
            policy.day_days,
            flow_sessions_days,
        ];
        let continuing = self.retention_continuation_policy == Some(policy_days);
        // Clear the previous tick's error first: a successful tick may still
        // record a marker write failure deeper in the pipeline.
        self.session_health.last_error = None;
        let started = Instant::now();
        let result = self.maintain_retention_inner(
            now_ms,
            policy,
            flow_sessions_days,
            continuing,
            defer_reclaim,
        );
        self.session_health.last_tick_duration_ms =
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok(_) => {}
            Err(error) => {
                self.session_health.maintenance_failures =
                    self.session_health.maintenance_failures.saturating_add(1);
                self.session_health.last_error = Some(error.error.to_string());
            }
        }
        self.publish_session_health();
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
        defer_reclaim: bool,
    ) -> Result<Option<DeferredReclaim>, MaintainRetentionError> {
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

        let mut pre_session_retention_error = None;
        let pre_session_retained_from_ms = match self.sessions_retained_from_ms() {
            Ok(cutoff) => cutoff,
            Err(error) => {
                // A sustained failure can leave the cutoff unreadable. Treat
                // nothing as archived so eviction and the degraded ceiling can
                // still run; the archive failure is reported below.
                tracing::warn!(%error, "could not confirm the pre-tick session retention cutoff");
                self.pending_retention_session_recovery = true;
                self.pending_retention_checkpoint = true;
                pre_session_retention_error = Some(error);
                0
            }
        };
        let pre_session_generation = match self.session_archive.as_ref() {
            Some(archive) => match archive.store().current_generation() {
                Ok(generation) => generation,
                Err(error) => {
                    // A failing archive must not abort the tick before eviction
                    // and the degraded ceiling can run.
                    tracing::warn!(%error, "could not read the pre-tick session generation");
                    self.pending_retention_session_recovery = true;
                    None
                }
            },
            None => None,
        };
        let stage_started = Instant::now();
        let archive_result =
            self.maintain_session_archive(now_ms, cool_before, flow_sessions_days, reservation);
        // An archive failure must not short-circuit the rest of the tick: the
        // hard ceiling, backlog accounting and degraded path still have to run.
        let (archived_candidates, mut archive_failure) = match archive_result {
            Ok(candidates) => (candidates, None),
            Err(error) => {
                let failure = if crate::manifest::was_renamed(self.archive.directory(), &error) {
                    self.pending_retention_manifest_sync = true;
                    post_commit(error)
                } else if let Some(archive) = &self.session_archive {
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
                                post_commit(error)
                            } else {
                                before_publication(error)
                            }
                        }
                        Err(read_error) => {
                            tracing::warn!(%error, "could not confirm failed session publication");
                            self.sessions_retained_from_ms = None;
                            self.pending_retention_session_recovery = true;
                            self.pending_retention_checkpoint = true;
                            post_commit(read_error)
                        }
                    }
                } else {
                    before_publication(error)
                };
                (Vec::new(), Some(failure))
            }
        };
        if let Some(error) = pre_session_retention_error
            && archive_failure.is_none()
        {
            archive_failure = Some(before_publication(error));
        }
        tracing::info!(target: "netqmon::maintenance", tick_id, stage = "session_archive_cow", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = archived_candidates.len(), output_rows = archived_candidates.len(), estimated_bytes = 0u64, executed = true, "maintenance stage complete");

        test_crash_point("after_archive");
        // A failed archive publication may also leave the recovered cutoff
        // unreadable. Fall back to the pre-tick value so eviction still runs;
        // sessions are then treated as unarchived (never dropped silently).
        let post_session_retained_from_ms = match self.sessions_retained_from_ms() {
            Ok(cutoff) => cutoff,
            Err(error) => {
                self.pending_retention_session_recovery = true;
                self.pending_retention_checkpoint = true;
                tracing::warn!(%error, "could not confirm the post-tick session retention cutoff");
                if archive_failure.is_none() {
                    archive_failure = Some(before_publication(error));
                }
                pre_session_retained_from_ms
            }
        };
        debug_assert!(post_session_retained_from_ms >= pre_session_retained_from_ms);
        let mut committed = post_session_retained_from_ms > pre_session_retained_from_ms;
        let archived_set: HashSet<FlowSessionKey> = archived_candidates.iter().copied().collect();
        let hot_evict_enabled = self.hot_session_evict_enabled();
        let mut projection = self.projection.take().expect("validated projection");
        let mut retention_guard = ReopenRequiredGuard::new(&self.reopen_required);
        let stale_cutoff = i64::try_from(now_ms.saturating_sub(projection.stale_open_grace_ms))
            .unwrap_or(i64::MAX);
        let doomed =
            projection.sessions_to_evict(now_ms, flow_sessions_days, post_session_retained_from_ms);
        let mut backup = self
            .session_archive
            .is_none()
            .then(|| RetentionProjectionBackup::new(&projection, &doomed));

        let step_result: Result<Option<DeferredReclaim>, MaintainRetentionError> = (|| {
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
            let retention_cutoff = (flow_sessions_days != 0).then(|| {
                i64::try_from(now_ms.saturating_sub(u64::from(flow_sessions_days) * 86_400_000))
                    .unwrap_or(i64::MAX)
            });
            let hard_ceiling = projection
                .max_sessions
                .saturating_mul(SESSION_HARD_CEILING_FACTOR)
                .max(SESSION_HARD_CEILING_FLOOR);
            let mut outcome = projection.evict_sessions(
                &self.ingest,
                doomed,
                &archived_set,
                retention_cutoff,
                backup.as_mut(),
            );
            let clear_before = retention_cutoff.map_or(post_session_retained_from_ms, |cutoff| {
                cutoff.max(post_session_retained_from_ms)
            });
            // Degraded ceiling: write the loss intent durably *before* removing
            // detail. If the dirty marker cannot be written, keep the sessions
            // hot (backpressure) and retry on a later tick.
            if outcome.retained_unarchived > 0
                && projection.sessions.len() > hard_ceiling
                && let Some(plan) = projection.plan_degraded_drops(
                    retention_cutoff,
                    (cool_before, stale_cutoff, post_session_retained_from_ms),
                    hard_ceiling,
                )
            {
                if self.detail_loss_retry_ready(now_ms) {
                    match self.stage_detail_loss(plan.delta, clear_before, now_ms) {
                        Ok(()) => {
                            projection.apply_degraded_drops(&self.ingest, &plan);
                            outcome.detail_dropped = plan.delta.rows;
                            outcome.dropped_bytes = plan.delta.bytes;
                            outcome.dropped_first_ms = plan.delta.first_ms;
                            outcome.dropped_last_ms = plan.delta.last_ms;
                        }
                        Err(error) => {
                            // Do not drop without a durable intent.
                            self.record_detail_loss_failure(now_ms, &error);
                            tracing::warn!(
                                target: "netqmon::maintenance",
                                tick_id,
                                retained_for_marker = plan.delta.rows,
                                "session detail loss marker is not durable; keeping detail hot instead of dropping it"
                            );
                        }
                    }
                } else {
                    // A recent marker failure: keep detail resident until the
                    // bounded retry is due.
                    tracing::debug!(
                        target: "netqmon::maintenance",
                        tick_id,
                        retained_for_marker = plan.delta.rows,
                        "detail loss marker retry is backing off"
                    );
                }
            }
            self.record_session_storage_health(&outcome);
            if outcome.retained_unarchived > 0 {
                tracing::warn!(
                    target: "netqmon::maintenance",
                    tick_id,
                    retained_unarchived = outcome.retained_unarchived,
                    "cold session archive is incomplete; keeping hot session detail for retry"
                );
            }
            if outcome.detail_dropped > 0 {
                tracing::error!(
                    target: "netqmon::maintenance",
                    tick_id,
                    detail_dropped = outcome.detail_dropped,
                    "hot session ceiling exceeded while the cold archive is unavailable;                      session detail dropped, rollup bytes preserved"
                );
            }
            self.pending_app_client_observations
                .extend(outcome.app_clients);
            if outcome.detail_dropped == 0 {
                // Nothing was staged this tick: clear an expired loss range or
                // establish the confirmation window.
                self.clear_expired_detail_loss(clear_before, now_ms);
                self.ensure_detail_loss_marker(now_ms);
            }
            test_crash_point("after_evict");
            if flow_sessions_days != 0 {
                let cutoff = now_ms.saturating_sub(u64::from(flow_sessions_days) * 86_400_000);
                projection.prune_summaries_before(&self.ingest, cutoff);
            }
            let stage_started = Instant::now();
            projection
                .refresh_app_classification(&self.ingest, self.session_archive.as_deref())
                .map_err(|error| wrap_err(committed, error))?;
            tracing::info!(target: "netqmon::maintenance", tick_id, stage = "app_classification_refresh", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
            if self.policy_flow_prune_due(now_ms) {
                self.prune_unpinned_policy_flows(&mut projection)
                    .map_err(|error| wrap_err(committed, error))?;
                self.last_policy_flow_prune_ms = Some(now_ms);
            }
            let hot_evict_keys: HashSet<FlowSessionKey> = if hot_evict_enabled {
                archived_candidates
                    .into_iter()
                    .filter(|key| projection.is_hot_evict_eligible(*key, cool_before, stale_cutoff))
                    .collect()
            } else {
                HashSet::new()
            };
            let hot_evicted = !hot_evict_keys.is_empty();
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
            #[cfg(any(test, feature = "test-support"))]
            let force_rotate = std::mem::take(&mut self.test_force_rotate_once);
            #[cfg(not(any(test, feature = "test-support")))]
            let force_rotate = false;
            let rotate_needed =
                self.pending_retention_rotate || self.ingest.needs_rotation() || force_rotate;
            let checkpoint_needed = self.pending_retention_checkpoint
                || self.ingest.needs_rotation()
                || evicted
                || outcome.detail_dropped > 0
                || layout != current
                || insight_evicted
                || has_coolable
                || contrib_retention_changed
                || hot_evicted
                || (self.pending_retention_rotate
                    && self.ingest.acknowledged_through()
                        > Self::checkpoint_through(&self.archive)
                            .map_err(|error| wrap_err(committed, error))?);
            let urgency = projection_checkpoint_urgency(
                checkpoint_needed,
                self.projection_checkpoint_interval_ms,
                self.last_projection_checkpoint_ms,
                now_ms,
                layout != current
                    || rotate_needed
                    || outcome.detail_dropped > 0
                    || self.pending_retention_checkpoint
                    || self.pending_retention_rotate,
            );
            if urgency == CheckpointUrgency::DeferredByInterval {
                tracing::debug!(
                    target: "netqmon::maintenance",
                    tick_id,
                    "projection checkpoint deferred by interval"
                );
            }
            if urgency == CheckpointUrgency::Immediate {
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
                        return Err(wrap_err(committed, publication.unwrap_err()));
                    }
                    self.pending_retention_manifest_sync = true;
                    let effective_cool_before = cold_contrib_enabled().then_some(cool_before);
                    projection.prune_contributions(layout.day_from(), effective_cool_before);
                    projection.uncheckpointed_session_recalls = false;
                }
                self.apply_published_retention_checkpoint(
                    &mut projection,
                    layout,
                    &hot_evict_keys,
                    now_ms,
                    rotate_needed,
                );
                committed = true;
                publication.map_err(post_commit)?;
                // The checkpoint now covers the degradation drops, so the
                // write-ahead marker can become a clean summary.
                self.detail_loss_checkpointed = true;
                self.seal_detail_loss(now_ms);
                tracing::info!(target: "netqmon::maintenance", tick_id, stage = "projection_checkpoint_write", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = disk_estimate, executed = true, "maintenance stage complete");
            }

            if rotate_needed {
                let stage_started = Instant::now();
                self.pending_retention_rotate = true;
                Self::rotate(
                    &self.archive,
                    &self.contrib_archive,
                    self.session_archive.as_deref(),
                    &mut self.ingest,
                    &projection,
                )
                .map_err(|e| wrap_err(committed, e))?;
                tracing::info!(target: "netqmon::maintenance", tick_id, stage = "rotate_dictionary_build", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
            }
            let deferred_reclaim = if defer_reclaim {
                Some(
                    self.prepare_deferred_reclaim(tick_id)
                        .map_err(|error| wrap_err(committed, error))?,
                )
            } else {
                let stage_started = Instant::now();
                Self::reclaim(
                    &self.archive,
                    &self.contrib_archive,
                    self.session_archive.as_deref(),
                    &self.ingest,
                )
                .map_err(|error| wrap_err(committed, error))?;
                tracing::info!(target: "netqmon::maintenance", tick_id, stage = "reclaim", elapsed_ms = stage_started.elapsed().as_millis() as u64, input_rows = 0u64, output_rows = 0u64, estimated_bytes = 0u64, executed = true, "maintenance stage complete");
                None
            };
            self.pending_retention_rotate = false;
            Ok(deferred_reclaim)
        })();

        if step_result.is_err()
            && !committed
            && let Some(backup) = backup
        {
            backup.restore(&mut projection);
        }
        self.projection = Some(projection);
        retention_guard.disarm();
        if self.ingest.requires_reopen() {
            self.reopen_required.store(true, Ordering::Release);
        }
        // The archive failure is reported after the eviction/health/degraded
        // stages have run, so backpressure and ceiling accounting are not lost.
        match (step_result, archive_failure) {
            (Err(error), _) => Err(error),
            (Ok(_), Some(error)) => Err(error),
            (Ok(deferred_reclaim), None) => Ok(deferred_reclaim),
        }
    }

    fn apply_published_retention_checkpoint(
        &mut self,
        projection: &mut Projection,
        layout: TierLayout,
        hot_evict_keys: &HashSet<FlowSessionKey>,
        now_ms: u64,
        rotate_needed: bool,
    ) {
        debug_assert!(self.pending_admission_checkpoint.is_some());
        self.pending_admission_checkpoint = None;
        self.pending_retention_checkpoint = false;
        self.last_projection_checkpoint_ms = Some(now_ms);
        projection.traffic.layout = layout;
        projection.traffic.unload_archive();
        for key in hot_evict_keys {
            if let Some(session) = projection.sessions.get(key)
                && let Some(entry) = Projection::cached_app_client_entry(session)
            {
                self.pending_app_client_observations.push(entry);
            }
            projection.evict_hot_session_to_cold(*key);
        }
        self.pending_retention_rotate |= rotate_needed;
    }

    fn prune_unpinned_policy_flows(&mut self, projection: &mut Projection) -> io::Result<()> {
        let full_sweep = self.policy_flow_prune_full_pending;
        let mut pending = std::mem::take(&mut self.pending_policy_flow_prune_candidates);
        pending.extend(projection.take_released_policy_flows());
        if let Some(archive) = self.session_archive.as_ref() {
            pending.extend(archive.store().take_released_policy_flows());
        }
        pending.extend(self.contrib_archive.store().take_released_policy_flows());
        if full_sweep {
            self.ingest.visit_policy_flow_ids(|id| {
                pending.insert(id);
            });
        }
        if pending.is_empty() {
            if full_sweep {
                self.policy_flow_prune_full_pending = false;
            }
            return Ok(());
        }
        let hot: HashSet<u64> = projection
            .sessions
            .values()
            .filter_map(|session| session.fact.policy_flow.map(|policy| policy.flow_id.0))
            .filter(|id| pending.contains(id))
            .collect();
        let mut unreferenced = Vec::new();
        for id in pending.iter().copied() {
            if hot.contains(&id) {
                continue;
            }
            let session_refs = self
                .session_archive
                .as_ref()
                .map_or(0, |archive| archive.store().policy_flow_ref_count(id));
            if session_refs != 0 {
                continue;
            }
            if self.contrib_archive.store().policy_flow_ref_count(id) != 0 {
                continue;
            }
            unreferenced.push(id);
        }
        if unreferenced.is_empty() {
            if full_sweep {
                self.policy_flow_prune_full_pending = false;
            }
            return Ok(());
        }
        let mut executed = false;
        let result = Self::with_unpinned_archives(
            &self.archive,
            &self.contrib_archive,
            self.session_archive.as_deref(),
            || {
                executed = true;
                self.ingest
                    .prune_policy_flow_candidates(unreferenced.iter().copied())
                    .map(|_| ())
            },
        );
        match result {
            Ok(()) => {
                if executed {
                    self.policy_flow_prune_full_pending = false;
                } else {
                    self.pending_policy_flow_prune_candidates = pending;
                }
                Ok(())
            }
            Err(error) => {
                self.pending_policy_flow_prune_candidates.extend(pending);
                Err(error)
            }
        }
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
                match SessionArchive::open(self.ingest.directory()) {
                    Ok((archive, manifest)) => {
                        self.sessions_retained_from_ms = Some(
                            manifest.map_or(0, |manifest| manifest.state.sessions_retained_from_ms),
                        );
                        self.session_archive = Some(Arc::new(archive));
                        self.reset_session_archive_status();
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

        let stale_cutoff = {
            let projection = self.projection()?;
            i64::try_from(now_ms.saturating_sub(projection.stale_open_grace_ms)).map_err(invalid)?
        };
        let mut rows = Vec::new();
        let mut archived_candidates = Vec::new();
        let mut newly_archived: Vec<(FlowSessionKey, u64)> = Vec::new();
        let mut discovered_status: Vec<(FlowSessionKey, Option<u64>)> = Vec::new();
        for (&key, session) in &self.projection()?.sessions {
            let Some(session_id) = session.cursor_id.as_deref() else {
                continue;
            };
            let last_seen = last_seen_sort_value(session.fact.last_seen_at_ms);
            // A row already in the archive is refreshed whenever its revision
            // moves. First-time archiving is gated on readiness: ended sessions
            // cool with the attribution window, open sessions only after the
            // stale grace. Archiving never implies the connection ended.
            if last_seen < state.sessions_retained_from_ms {
                continue;
            }
            let existing_rev = if session.archive_status_known {
                session.archived_revision
            } else {
                let rev = snapshot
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
                    .flatten()
                    .map(|row| row.revision);
                discovered_status.push((key, rev));
                rev
            };
            let needs_archive = match existing_rev {
                Some(rev) => rev < session.fact.revision,
                None => {
                    Projection::session_cold_ready(
                        session,
                        cool_before,
                        stale_cutoff,
                        state.sessions_retained_from_ms,
                    ) && session
                        .recent_evidence_at_ms
                        .is_none_or(|at| at < cool_before)
                }
            };
            if needs_archive {
                rows.push(cold_session_row(session)?);
                archived_candidates.push(key);
                newly_archived.push((key, session.fact.revision));
            } else if existing_rev.is_some() {
                archived_candidates.push(key);
            }
        }
        if !discovered_status.is_empty() {
            let projection = self.projection.as_mut().expect("validated projection");
            for (key, rev) in discovered_status {
                if let Some(session) = projection.sessions.get_mut(&key) {
                    session.archived_revision = rev;
                    session.archive_status_known = true;
                }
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
            if !newly_archived.is_empty() {
                let projection = self.projection.as_mut().expect("validated projection");
                for (key, rev) in newly_archived {
                    if let Some(session) = projection.sessions.get_mut(&key) {
                        session.archived_revision = Some(rev);
                        session.archive_status_known = true;
                    }
                }
            }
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
        let max_bytes = reservation.available_output_budget();
        self.archive
            .compact_with(max_bytes, |bytes| reservation.reserve(bytes))
    }

    /// Merge bounded contribution-archive partitions. This archive is read
    /// during late reattribution and session reclassification; leaving it at
    /// one part per ingest hour makes lookups reopen hundreds of Parquet files.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while a generation is pinned, or an archive error.
    pub fn compact_contrib(&mut self) -> io::Result<bool> {
        self.contrib_archive.compact()
    }

    /// Merges the multi-part / COW-delta session partitions of one hour.
    ///
    /// # Errors
    ///
    /// Returns `WouldBlock` while a generation is pinned, or an archive error.
    pub fn compact_sessions(&mut self) -> io::Result<bool> {
        let changed = match &self.session_archive {
            Some(archive) => archive.compact(),
            None => Ok(false),
        }?;
        if changed {
            self.merge_app_client_cache(Vec::new());
        }
        Ok(changed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckpointUrgency {
    NotNeeded,
    DeferredByInterval,
    Immediate,
}

fn projection_checkpoint_urgency(
    checkpoint_needed: bool,
    interval_ms: u64,
    last_checkpoint_ms: Option<u64>,
    now_ms: u64,
    must_checkpoint_immediately: bool,
) -> CheckpointUrgency {
    if !checkpoint_needed {
        return CheckpointUrgency::NotNeeded;
    }
    let interval_elapsed = interval_ms == 0
        || last_checkpoint_ms.is_none_or(|last| now_ms.saturating_sub(last) >= interval_ms);
    if must_checkpoint_immediately || interval_elapsed {
        CheckpointUrgency::Immediate
    } else {
        CheckpointUrgency::DeferredByInterval
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_urgency_defers_within_interval_unless_immediate_event() {
        assert_eq!(
            projection_checkpoint_urgency(false, 60_000, Some(10_000), 20_000, false),
            CheckpointUrgency::NotNeeded
        );
        assert_eq!(
            projection_checkpoint_urgency(true, 60_000, Some(10_000), 20_000, false),
            CheckpointUrgency::DeferredByInterval
        );
        assert_eq!(
            projection_checkpoint_urgency(true, 60_000, Some(10_000), 20_000, true),
            CheckpointUrgency::Immediate
        );
        assert_eq!(
            projection_checkpoint_urgency(true, 60_000, Some(10_000), 70_000, false),
            CheckpointUrgency::Immediate
        );
        assert_eq!(
            projection_checkpoint_urgency(true, 0, Some(10_000), 10_001, false),
            CheckpointUrgency::Immediate
        );
    }
}
