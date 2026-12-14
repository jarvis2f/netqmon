use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use netqmon_storage::behavior::rules::{
    BehaviorEvaluationOutput, BehaviorEvaluator, STANDARD_WINDOW_DURATION_MS,
    is_device_any_rule_candidate,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorReasonCode as Reason, BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, GatewayId};
use tokio::sync::mpsc;

use super::metrics::{BehaviorMetricsSnapshot, Loss};
use super::window::{Window, floor};
use super::{Batch, BehaviorConfig, CancellationToken, MINUTE, now_ms};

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
        Self {
            window: Window::new(&config, now),
            config,
            loss,
            cancel,
            metrics: BehaviorMetricsSnapshot::default(),
            cursor: None,
            published_ends: [None; 3],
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
            self.window
                .mark_loss(self.loss.through_ms.load(Ordering::Acquire));
            self.metrics.handoff_dropped_batches = drops;
            self.metrics.handoff_dropped_events = self.loss.events.load(Ordering::Relaxed);
        }
        let guard = Guard {
            cancel: &self.cancel,
            deadline: start + self.config.tick_deadline,
        };
        let result = self
            .evaluate(now, generation, &guard)
            .await
            .and_then(|tick| {
                let cursor = tick.current.evaluated.last().copied().or(self.cursor);
                let mut metrics = self.metrics;
                metrics.completed(&tick);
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
                Ok((cursor, metrics))
            });
        match result {
            Err(Abort::Cancelled) => self.metrics.ticks_cancelled += 1,
            Err(Abort::Deadline) => {
                self.metrics.ticks_timed_out += 1;
                self.metrics.budget_hits += 1;
            }
            Ok((cursor, metrics)) => {
                self.metrics = metrics;
                self.cursor = cursor;
                let end = floor(now);
                if self.published_ends[0] != Some(end) {
                    self.published_ends.rotate_right(1);
                    self.published_ends[0] = Some(end);
                }
                self.window.published();
            }
        }
        self.metrics.window_memory_bytes = self.window.bytes;
        self.metrics.last_tick_duration_us =
            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        tracing::debug!(metrics = ?self.metrics, store_lock_hold_us = self.metrics.store_lock_hold_us,
            cold_rows_decoded = self.metrics.cold_rows_decoded, "traffic behavior tick");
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
        for (device, (up, down)) in totals {
            guard.check()?;
            if is_device_any_rule_candidate(up, down, rules) {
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
        // Allow for allocator/tree overhead and transient summaries on top of
        // TB-12's per-group, session, peer, rule and output estimates.
        let budget = BehaviorBudget {
            max_memory_bytes: *free / 3,
            ..BehaviorBudget::default()
        };
        let mut evaluator = BehaviorEvaluator::new(window, coverage, budget, rules.clone());
        if !evaluated.is_empty() {
            for (i, (minute, key, counts)) in self.window.rows(window).enumerate() {
                guard.checkpoint(i).await?;
                if evaluated.contains(&(key.0.gateway_id, key.1.device_id)) {
                    evaluator.push(&counts.input(minute, key));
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
}
