//! Per-key history. Only the prefix older than the replaceable slots is final.
use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use netqmon_storage::behavior::{
    BehaviorCoverage, BehaviorFeatureSummary, BehaviorGroupKey, BehaviorReasonCode, BehaviorWindow,
};
use serde::Serialize;

const K: usize = 6;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BehaviorLifecycleState {
    #[default]
    Observing,
    Active,
    Resolved,
    Stale,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SlotOutcome {
    CompleteHit,
    CompleteMiss,
    Partial(BTreeSet<BehaviorReasonCode>),
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Slot {
    pub window: BehaviorWindow,
    pub outcome: SlotOutcome,
    pub features: BehaviorFeatureSummary,
    pub coverage: Arc<BehaviorCoverage>,
    pub group: BehaviorGroupKey,
    // The byte pre-filter proves a miss without measuring the group's bytes.
    pub measured: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Fold {
    pub state: BehaviorLifecycleState,
    pub consecutive_hits: u64,
    pub consecutive_misses: u64,
    pub active_since_window_end_ms: Option<i64>,
    pub last_evaluated_window_end_ms: i64,
    pub last_hit_window: Option<BehaviorWindow>,
    pub last_hit_features: Option<BehaviorFeatureSummary>,
}

impl Fold {
    fn apply(&mut self, slot: &Slot, tolerance: i64) {
        use BehaviorLifecycleState::{Active, Resolved};
        let end = slot.window.to_ms();
        if end - self.last_evaluated_window_end_ms > tolerance {
            *self = Self::default();
        }
        self.last_evaluated_window_end_ms = end;
        match slot.outcome {
            SlotOutcome::CompleteHit => {
                self.consecutive_hits = self.consecutive_hits.saturating_add(1);
                self.consecutive_misses = 0;
                if slot.measured {
                    self.last_hit_window = Some(slot.window);
                    self.last_hit_features = Some(slot.features);
                }
                if self.consecutive_hits >= 2 {
                    self.state = Active;
                    self.active_since_window_end_ms.get_or_insert(end);
                }
            }
            SlotOutcome::CompleteMiss => {
                self.consecutive_hits = 0;
                if self.state == Active {
                    self.consecutive_misses += 1;
                    if self.consecutive_misses >= 3 {
                        self.state = Resolved;
                        self.active_since_window_end_ms = None;
                    }
                }
            }
            SlotOutcome::Partial(_) => {
                self.consecutive_hits = 0;
                self.consecutive_misses = 0;
            }
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct History {
    prefix: Fold,
    slots: VecDeque<Arc<Slot>>,
    pub fold: Fold,
}

impl History {
    pub fn latest(&self) -> &Slot {
        self.slots.back().expect("a tracked key has an evaluation")
    }

    pub fn contains(&self, end: i64) -> bool {
        self.slots.iter().any(|slot| slot.window.to_ms() == end)
    }

    pub fn record(&mut self, slot: Slot, tolerance: i64) -> bool {
        let end = slot.window.to_ms();
        match self.slots.binary_search_by_key(&end, |s| s.window.to_ms()) {
            Ok(index) => {
                if *self.slots[index] == slot {
                    return false;
                }
                self.slots[index] = Arc::new(slot);
            }
            Err(mut index) => {
                if self.slots.len() == K {
                    if index == 0 {
                        return false;
                    }
                    self.prefix
                        .apply(&self.slots.pop_front().unwrap(), tolerance);
                    index -= 1;
                }
                self.slots.insert(index, Arc::new(slot));
            }
        }
        self.fold = self.prefix;
        for slot in &self.slots {
            self.fold.apply(slot, tolerance);
        }
        true
    }

    // Skips are not evaluations. Keep the underlying history available for
    // corrections and replay the same gap check when an evaluation resumes.
    pub fn mark_stale(&mut self, end: i64, tolerance: i64) -> bool {
        if end - self.fold.last_evaluated_window_end_ms <= tolerance
            || self.fold.state == BehaviorLifecycleState::Stale
        {
            return false;
        }
        self.fold = Fold {
            state: BehaviorLifecycleState::Stale,
            last_evaluated_window_end_ms: self.fold.last_evaluated_window_end_ms,
            last_hit_window: self.fold.last_hit_window,
            last_hit_features: self.fold.last_hit_features,
            ..Fold::default()
        };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behavior::MINUTE;
    use netqmon_storage::behavior::{BehaviorScope, DeviceGroupKey, rules::complete_coverage};
    use netqmon_storage::engine::{DeviceId, GatewayId};

    #[test]
    fn ordered_six_slot_suffix_preserves_its_prefix_and_rejects_older_replacements() {
        let slot = |index: i64, outcome| {
            let window = BehaviorWindow::new(index * MINUTE, (index + 10) * MINUTE).unwrap();
            Slot {
                window,
                outcome,
                coverage: Arc::new(complete_coverage(window)),
                features: BehaviorFeatureSummary::default(),
                measured: true,
                group: BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: GatewayId(1),
                    device_id: DeviceId(1),
                    scope: BehaviorScope::Internet,
                }),
            }
        };
        let mut history = History::default();
        for index in [0, 1, 2, 3, 4, 5, 7, 6] {
            assert!(history.record(slot(index, SlotOutcome::CompleteHit), 3 * MINUTE));
            assert!(history.slots.len() <= K);
        }
        assert_eq!(history.slots.len(), K);
        assert!(
            history
                .slots
                .iter()
                .map(|s| s.window.from_ms())
                .eq((2..8).map(|i| i * MINUTE))
        );
        assert_eq!(history.fold.consecutive_hits, 8);
        assert!(!history.record(slot(1, SlotOutcome::CompleteMiss), 3 * MINUTE));
        assert!(history.record(slot(6, SlotOutcome::CompleteMiss), 3 * MINUTE));
        assert_eq!(history.fold.consecutive_hits, 1);
        assert_eq!(history.fold.active_since_window_end_ms, Some(11 * MINUTE));
    }
}
