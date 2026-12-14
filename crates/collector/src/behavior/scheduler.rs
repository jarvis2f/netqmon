use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use netqmon_storage::behavior::rules::{
    BehaviorEvaluationOutput, BehaviorEvaluator, STANDARD_WINDOW_DURATION_MS,
    is_device_any_rule_candidate, is_device_candidate_for_rule, is_port_candidate_for_multi_peer,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorCoverage, BehaviorReasonCode as Reason,
    BehaviorRuleId, BehaviorScope, BehaviorWindow, PortGroupKey,
};
use netqmon_storage::engine::{DeviceId, GatewayId};
use tokio::sync::mpsc;

use super::metrics::{BehaviorMetricsSnapshot, Loss};
use super::window::{Window, floor};
use super::{Batch, BehaviorConfig, CancellationToken, MEMORY_LIMIT, MINUTE, now_ms};

type Device = (GatewayId, DeviceId);

pub(crate) struct WindowEvaluation {
    pub output: BehaviorEvaluationOutput,
    pub evaluated: Vec<Device>,
    pub skipped: Vec<Device>,
}

pub(crate) struct BehaviorTickEvaluation {
    pub generation: u64,
    pub computed_at_ms: i64,
    pub rule_version: String,
    pub current: WindowEvaluation,
    /// Replacements in ascending window-end order. No state transitions here.
    pub late: Vec<WindowEvaluation>,
}

/// One immutable rule configuration per generation. A replacement worker's
/// sink must advance the generation before retiring the previous worker.
pub(crate) trait BehaviorTickSink: Send + Sync + 'static {
    fn generation(&self) -> u64;
    fn publish(
        &self,
        tick: BehaviorTickEvaluation,
        metrics: &mut BehaviorMetricsSnapshot,
        check: impl Fn() -> Result<(), Abort>,
    ) -> Result<(), Abort>;
}

pub(crate) struct Scheduler {
    config: BehaviorConfig,
    pub window: Window,
    pub metrics: BehaviorMetricsSnapshot,
    loss: Arc<Loss>,
    cancel: CancellationToken,
    cursor: Option<Device>,
    published_ends: [Option<i64>; 3],
    was_ready: bool,
    last_degraded_reasons: BTreeSet<Reason>,
}

#[derive(Debug)]
pub(crate) enum Abort {
    Cancelled,
    Deadline,
}

struct Guard<'a> {
    cancel: &'a CancellationToken,
    deadline: Instant,
}

impl Guard<'_> {
    fn check(&self) -> Result<(), Abort> {
        if self.cancel.is_cancelled() {
            Err(Abort::Cancelled)
        } else if Instant::now() >= self.deadline {
            Err(Abort::Deadline)
        } else {
            Ok(())
        }
    }

    async fn checkpoint(&self, index: usize) -> Result<(), Abort> {
        if index % 256 == 0 {
            tokio::task::yield_now().await;
        }
        self.check()
    }
}

impl Scheduler {
    pub(crate) fn new(
        config: BehaviorConfig,
        now: i64,
        loss: Arc<Loss>,
        cancel: CancellationToken,
    ) -> Self {
        let window = Window::new(&config, now);
        let metrics = BehaviorMetricsSnapshot {
            window_memory_limit_bytes: window.limit,
            ..BehaviorMetricsSnapshot::default()
        };
        Self {
            window,
            config,
            loss,
            cancel,
            metrics,
            cursor: None,
            published_ends: [None; 3],
            was_ready: false,
            last_degraded_reasons: BTreeSet::new(),
        }
    }

    pub(super) async fn run(
        mut self,
        mut receiver: mpsc::Receiver<Batch>,
        sink: impl BehaviorTickSink,
    ) {
        let generation = sink.generation();
        let mut timer = tokio::time::interval(self.config.tick_interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => break,
                _ = timer.tick() => {
                    // Include the already queued prefix without chasing busy
                    // writers forever or allowing an unbounded drain.
                    for _ in 0..receiver.len() {
                        if let Ok(batch) = receiver.try_recv() {
                            self.ingest(batch, now_ms()).await;
                        }
                    }
                    self.tick(now_ms(), generation, &sink).await;
                }
                batch = receiver.recv() => {
                    let Some(batch) = batch else {break};
                    self.ingest(batch, now_ms()).await;
                }
            }
        }
    }

    pub(crate) async fn ingest(&mut self, batch: Batch, now: i64) {
        self.window.rotate(now);
        let gateway = self.window.intern_gateway(&batch.gateway);
        for (index, change) in batch.events.into_iter().enumerate() {
            if index % 256 == 0 {
                tokio::task::yield_now().await;
                if self.cancel.is_cancelled() {
                    return;
                }
            }
            self.window.apply(&gateway, change);
        }
    }

    pub(crate) async fn tick(&mut self, now: i64, generation: u64, sink: &impl BehaviorTickSink) {
        let start = Instant::now();
        self.metrics.ticks_total += 1;
        self.window.rotate(now);
        let drops = self.loss.batches.load(Ordering::Acquire);
        if drops != self.metrics.handoff_dropped_batches {
            let through_ms = self.loss.through_ms.load(Ordering::Acquire);
            self.window.mark_loss(through_ms);
            self.metrics.handoff_dropped_batches = drops;
            self.metrics.handoff_dropped_events = self.loss.events.load(Ordering::Relaxed);
            tracing::warn!(
                dropped_batches = self.metrics.handoff_dropped_batches,
                dropped_events = self.metrics.handoff_dropped_events,
                through_ms,
                "traffic behavior handoff dropped committed batches"
            );
        }
        self.metrics.window_memory_bytes = self.window.bytes;
        self.metrics.window_memory_limit_bytes = self.window.limit;
        let guard = Guard {
            cancel: &self.cancel,
            deadline: start + self.config.tick_deadline,
        };
        let result = self
            .evaluate(now, generation, &guard)
            .await
            .and_then(|tick| {
                let cursor = tick.current.evaluated.last().copied().or(self.cursor);
                let not_ready = tick
                    .current
                    .output
                    .coverage
                    .reason_codes
                    .contains(&Reason::NotReady);
                let degraded_reasons: BTreeSet<Reason> = std::iter::once(&tick.current)
                    .chain(&tick.late)
                    .flat_map(|window| window.output.coverage.reason_codes.iter().copied())
                    .filter(|r| !matches!(r, Reason::NotReady | Reason::HistoryUnconfirmed))
                    .collect();
                let mut metrics = self.metrics;
                metrics.completed(&tick);
                metrics.window_memory_bytes = self.window.bytes;
                metrics.window_memory_limit_bytes = self.window.limit;
                metrics.last_tick_duration_us =
                    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                // Nothing in the sink may observe a stale or aborted tick, including
                // its late replacements. Advance rotation only after publication.
                let check = || {
                    if self.loss.batches.load(Ordering::Acquire) != drops {
                        return Err(Abort::Cancelled);
                    }
                    guard.check()
                };
                if sink.generation() != generation {
                    return Err(Abort::Cancelled);
                }
                check()?;
                sink.publish(tick, &mut metrics, check)?;
                Ok((cursor, metrics, not_ready, degraded_reasons))
            });
        match result {
            Err(Abort::Cancelled) => self.metrics.ticks_cancelled += 1,
            Err(Abort::Deadline) => {
                self.metrics.ticks_timed_out += 1;
                self.metrics.budget_hits += 1;
                tracing::warn!(
                    tick_deadline_ms =
                        u64::try_from(self.config.tick_deadline.as_millis()).unwrap_or(u64::MAX),
                    elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
                    window_memory_bytes = self.window.bytes,
                    window_memory_limit_bytes = self.window.limit,
                    "traffic behavior tick exceeded deadline"
                );
            }
            Ok((cursor, metrics, not_ready, degraded_reasons)) => {
                self.metrics = metrics;
                self.cursor = cursor;
                let end = floor(now);
                if self.published_ends[0] != Some(end) {
                    self.published_ends.rotate_right(1);
                    self.published_ends[0] = Some(end);
                }
                self.window.published();
                self.log_tick_transitions(not_ready, degraded_reasons);
            }
        }
        self.metrics.window_memory_bytes = self.window.bytes;
        self.metrics.window_memory_limit_bytes = self.window.limit;
        self.metrics.last_tick_duration_us =
            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        tracing::debug!(metrics = ?self.metrics, store_lock_hold_us = self.metrics.store_lock_hold_us,
            cold_rows_decoded = self.metrics.cold_rows_decoded, "traffic behavior tick");
    }

    fn log_tick_transitions(&mut self, not_ready: bool, degraded_reasons: BTreeSet<Reason>) {
        if !self.was_ready && !not_ready && degraded_reasons.is_empty() {
            self.was_ready = true;
            tracing::info!(
                window_memory_bytes = self.metrics.window_memory_bytes,
                window_memory_limit_bytes = self.metrics.window_memory_limit_bytes,
                last_tick_duration_us = self.metrics.last_tick_duration_us,
                candidates_total = self.metrics.candidates_total_last,
                cached_entries = self.metrics.cached_entries,
                "traffic behavior analysis ready"
            );
        }
        if degraded_reasons != self.last_degraded_reasons {
            if degraded_reasons.is_empty() {
                if !self.last_degraded_reasons.is_empty() {
                    tracing::info!(
                        window_memory_bytes = self.metrics.window_memory_bytes,
                        window_memory_limit_bytes = self.metrics.window_memory_limit_bytes,
                        last_tick_duration_us = self.metrics.last_tick_duration_us,
                        "traffic behavior window recovered to complete coverage"
                    );
                }
            } else {
                tracing::warn!(
                    ?degraded_reasons,
                    window_memory_bytes = self.metrics.window_memory_bytes,
                    window_memory_limit_bytes = self.metrics.window_memory_limit_bytes,
                    last_tick_duration_us = self.metrics.last_tick_duration_us,
                    candidates_total = self.metrics.candidates_total_last,
                    candidates_skipped = self.metrics.candidates_skipped_last,
                    handoff_dropped_batches = self.metrics.handoff_dropped_batches,
                    "traffic behavior window degraded"
                );
            }
            self.last_degraded_reasons = degraded_reasons;
        }
    }

    async fn evaluate(
        &self,
        now: i64,
        generation: u64,
        guard: &Guard<'_>,
    ) -> Result<BehaviorTickEvaluation, Abort> {
        guard.check()?;
        let end = floor(now);
        let bounds = |to| {
            BehaviorWindow::new(to - STANDARD_WINDOW_DURATION_MS, to).map_err(|_| Abort::Cancelled)
        };
        let mut free = self.window.limit - self.window.bytes;
        let mut selected = Vec::new();
        let current = self
            .evaluate_window(bounds(end)?, guard, &mut selected, &mut free)
            .await?;
        let mut late = Vec::new();
        for offset in (1..=self.config.late_recompute_minutes).rev() {
            let to = end - i64::try_from(offset).unwrap() * MINUTE;
            if self.published_ends.contains(&Some(to)) && self.window.dirty(bounds(to)?) {
                late.push(
                    self.evaluate_window(bounds(to)?, guard, &mut selected, &mut free)
                        .await?,
                );
            }
        }
        Ok(BehaviorTickEvaluation {
            generation,
            computed_at_ms: now,
            rule_version: self.config.rule_config.rule_version.clone(),
            current,
            late,
        })
    }

    async fn evaluate_window(
        &self,
        window: BehaviorWindow,
        guard: &Guard<'_>,
        selected: &mut Vec<Device>,
        free: &mut u64,
    ) -> Result<WindowEvaluation, Abort> {
        let mut coverage = self.window.coverage(window);
        let mut totals = BTreeMap::<Device, (u64, u64)>::new();
        if coverage.completeness == BehaviorCompleteness::Complete {
            for (i, (_, (key, slice), counts)) in self.window.rows(window).enumerate() {
                guard.checkpoint(i).await?;
                if slice.device_id == DeviceId::UNIDENTIFIED {
                    continue;
                }
                let device = (key.gateway_id, slice.device_id);
                // Include tree nodes and both selection vectors. Retain this
                // charge across late evaluations sharing the tick's budget.
                if !totals.contains_key(&device) {
                    let Some(remaining) = free.checked_sub(256) else {
                        coverage.reason_codes.insert(Reason::BudgetMemoryExceeded);
                        break;
                    };
                    *free = remaining;
                }
                let (up, down) = totals.entry(device).or_default();
                if let (Some(u), Some(d)) = (
                    up.checked_add(counts.upload),
                    down.checked_add(counts.download),
                ) {
                    (*up, *down) = (u, d);
                } else {
                    coverage.reason_codes.insert(Reason::CounterOverflow);
                    break;
                }
            }
        }
        if !coverage.reason_codes.is_empty() {
            coverage.completeness = BehaviorCompleteness::Partial;
            coverage.scan_partial = true;
            totals.clear();
        }
        let rules = &self.config.rule_config;
        let mut candidates = Vec::new();
        let mut multi_peer_capable = HashSet::new();
        for (device, (up, down)) in totals {
            guard.check()?;
            if is_device_any_rule_candidate(up, down, rules) {
                if is_device_candidate_for_rule(BehaviorRuleId::MultiPeerUpload, up, down, rules) {
                    multi_peer_capable.insert(device);
                }
                candidates.push(device);
            }
        }
        if let Some(cursor) = self.cursor {
            let next = candidates.partition_point(|key| *key <= cursor);
            candidates.rotate_left(next);
        }
        let mut evaluated = Vec::new();
        let mut skipped = Vec::new();
        for device in candidates {
            guard.check()?;
            if !selected.contains(&device) {
                if selected.len() == self.config.max_candidates_per_tick {
                    skipped.push(device);
                    continue;
                }
                selected.push(device);
            }
            evaluated.push(device);
        }
        let evaluated_set: HashSet<Device> = evaluated.iter().copied().collect();
        let multi_peer_evaluated: HashSet<Device> = evaluated_set
            .iter()
            .copied()
            .filter(|device| multi_peer_capable.contains(device))
            .collect();
        let eligible_ports = self
            .collect_eligible_ports(window, &multi_peer_evaluated, &mut coverage, guard, free)
            .await?;
        let budget = self.evaluator_budget(*free);
        let is_complete = coverage.completeness == BehaviorCompleteness::Complete;
        let mut evaluator = BehaviorEvaluator::new(window, coverage, budget, rules.clone());
        if !evaluated_set.is_empty() && is_complete {
            for (i, (minute, key, counts)) in self.window.rows(window).enumerate() {
                guard.checkpoint(i).await?;
                if evaluated_set.contains(&(key.0.gateway_id, key.1.device_id)) {
                    let track_port = !eligible_ports.is_empty()
                        && eligible_ports.contains(&port_group_key(&key.0, key.1.device_id));
                    evaluator.push_with_port_tracking(&counts.input(minute, key), track_port);
                }
            }
        }
        guard.check()?;
        let output = evaluator.finish();
        guard.check()?;
        *free = free.saturating_sub(output.estimated_memory_bytes.saturating_mul(3));
        Ok(WindowEvaluation {
            output,
            evaluated,
            skipped,
        })
    }

    async fn collect_eligible_ports(
        &self,
        window: BehaviorWindow,
        multi_peer_evaluated: &HashSet<Device>,
        coverage: &mut BehaviorCoverage,
        guard: &Guard<'_>,
        free: &mut u64,
    ) -> Result<HashSet<PortGroupKey>, Abort> {
        const PORT_PREFILTER_ENTRY_BYTES: u64 = 64;

        let mut eligible_ports = HashSet::new();
        if multi_peer_evaluated.is_empty()
            || coverage.completeness != BehaviorCompleteness::Complete
        {
            return Ok(eligible_ports);
        }
        let mut scratch_free = *free;
        let mut port_uploads = HashMap::<PortGroupKey, u64>::new();
        for (i, (_, (key, slice), counts)) in self.window.rows(window).enumerate() {
            guard.checkpoint(i).await?;
            if counts.upload == 0
                || !multi_peer_evaluated.contains(&(key.gateway_id, slice.device_id))
            {
                continue;
            }
            let port_key = port_group_key(&key, slice.device_id);
            if !port_uploads.contains_key(&port_key) {
                let Some(remaining) = scratch_free.checked_sub(PORT_PREFILTER_ENTRY_BYTES) else {
                    coverage.reason_codes.insert(Reason::BudgetMemoryExceeded);
                    break;
                };
                scratch_free = remaining;
            }
            let total = port_uploads.entry(port_key).or_default();
            let Some(next) = total.checked_add(counts.upload) else {
                coverage.reason_codes.insert(Reason::CounterOverflow);
                break;
            };
            *total = next;
        }
        if coverage.reason_codes.is_empty() {
            let rules = &self.config.rule_config;
            for (port_key, upload) in port_uploads {
                if is_port_candidate_for_multi_peer(upload, rules) {
                    eligible_ports.insert(port_key);
                }
            }
            *free = free.saturating_sub(
                (eligible_ports.len() as u64).saturating_mul(PORT_PREFILTER_ENTRY_BYTES),
            );
        } else {
            coverage.completeness = BehaviorCompleteness::Partial;
            coverage.scan_partial = true;
        }
        Ok(eligible_ports)
    }

    fn evaluator_budget(&self, free: u64) -> BehaviorBudget {
        // Allow for allocator/tree overhead and transient summaries on top of
        // TB-12's per-group, session, peer, rule and output estimates.
        let default_budget = BehaviorBudget::default();
        let scale = (self.config.max_memory_bytes / MEMORY_LIMIT).max(1);
        let scale_usize = usize::try_from(scale).unwrap_or(usize::MAX);
        BehaviorBudget {
            max_rows: default_budget.max_rows.saturating_mul(scale),
            max_memory_bytes: free / 3,
            max_wall_time_ms: u64::try_from(self.config.tick_deadline.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
            max_candidates: self.config.max_candidates_per_tick,
            max_groups: default_budget.max_groups.saturating_mul(scale_usize),
            max_peers: default_budget.max_peers.saturating_mul(scale_usize),
        }
    }
}

fn port_group_key(
    key: &netqmon_storage::engine::FlowSessionKey,
    device_id: DeviceId,
) -> PortGroupKey {
    PortGroupKey {
        gateway_id: key.gateway_id,
        device_id,
        client_ip: key.client_ip.into(),
        protocol: key.protocol,
        client_port: key.client_port,
        scope: BehaviorScope::Internet,
    }
}
