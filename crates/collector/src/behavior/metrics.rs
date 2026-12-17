use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct BehaviorMetricsSnapshot {
    pub ticks_total: u64,
    pub ticks_completed: u64,
    pub ticks_cancelled: u64,
    pub ticks_timed_out: u64,
    pub ticks_not_ready: u64,
    pub ticks_degraded: u64,
    pub candidates_total_last: usize,
    pub candidates_evaluated_last: usize,
    pub candidates_skipped_last: usize,
    pub backlog_peak: usize,
    pub handoff_dropped_batches: u64,
    pub handoff_dropped_events: u64,
    pub window_memory_bytes: u64,
    pub window_memory_limit_bytes: u64,
    pub last_tick_duration_us: u64,
    pub store_lock_hold_us: u64,
    pub cold_rows_decoded: u64,
    pub budget_hits: u64,
    pub cached_entries: usize,
    pub cache_evictions: u64,
    pub stale_transitions: u64,
    pub late_refolds: u64,
}

/// Loss must be observable even when the channel itself has no room.
#[derive(Default)]
pub(crate) struct Loss {
    pub batches: AtomicU64,
    pub events: AtomicU64,
    pub through_ms: AtomicI64,
}

impl Loss {
    pub(super) fn record(&self, count: u64, through_ms: i64) {
        self.through_ms.fetch_max(through_ms, Ordering::Release);
        self.events.fetch_add(count, Ordering::Relaxed);
        self.batches.fetch_add(1, Ordering::Release);
    }
}

impl BehaviorMetricsSnapshot {
    pub(super) fn completed(&mut self, tick: &super::scheduler::BehaviorTickEvaluation) {
        use netqmon_storage::behavior::BehaviorReasonCode as Reason;
        self.ticks_completed += 1;
        self.candidates_evaluated_last = tick.current.evaluated.len();
        self.candidates_skipped_last = tick.current.skipped.len();
        self.candidates_total_last = self.candidates_evaluated_last + self.candidates_skipped_last;
        self.backlog_peak = self.backlog_peak.max(self.candidates_skipped_last);
        let reasons = &tick.current.output.coverage.reason_codes;
        self.ticks_not_ready += u64::from(reasons.contains(&Reason::NotReady));
        let mut degraded = false;
        for window in std::iter::once(&tick.current).chain(&tick.late) {
            let reasons = &window.output.coverage.reason_codes;
            degraded |= reasons
                .iter()
                .any(|r| !matches!(r, Reason::NotReady | Reason::HistoryUnconfirmed));
            self.budget_hits += u64::from(reasons.iter().any(|r| {
                matches!(
                    r,
                    Reason::BudgetMemoryExceeded
                        | Reason::BudgetGroupsExceeded
                        | Reason::BudgetRowsExceeded
                        | Reason::BudgetPeersExceeded
                )
            }));
        }
        self.ticks_degraded += u64::from(degraded);
    }
}
