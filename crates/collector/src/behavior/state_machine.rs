//! Per-key history. Only the prefix older than the replaceable slots is final.
use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use netqmon_storage::behavior::{
    BehaviorCoverage, BehaviorFeatureSummary, BehaviorGroupKey, BehaviorReasonCode, BehaviorRuleId,
    BehaviorWindow,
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
    pub episode_active_since_ms: Option<i64>,
    pub episode_ended_at_ms: Option<i64>,
    pub episode_peak_consecutive_hits: u64,
    pub episode_peak_window: Option<BehaviorWindow>,
    pub episode_peak_features: Option<BehaviorFeatureSummary>,
    streak_peak_window: Option<BehaviorWindow>,
    streak_peak_features: Option<BehaviorFeatureSummary>,
}

fn primary_metric_bytes(rule: BehaviorRuleId, features: &BehaviorFeatureSummary) -> u64 {
    match rule {
        BehaviorRuleId::SustainedDownload => features.download_bytes,
        BehaviorRuleId::SustainedUpload
        | BehaviorRuleId::MultiPeerUpload
        | BehaviorRuleId::DeviceMultiPeerUpload => features.upload_bytes,
        BehaviorRuleId::SustainedBidirectional => features
            .upload_bytes
            .saturating_add(features.download_bytes),
    }
}

fn update_peak(
    rule: BehaviorRuleId,
    peak_window: &mut Option<BehaviorWindow>,
    peak_features: &mut Option<BehaviorFeatureSummary>,
    window: BehaviorWindow,
    features: BehaviorFeatureSummary,
) {
    let should_replace = peak_features.as_ref().is_none_or(|current| {
        primary_metric_bytes(rule, &features) >= primary_metric_bytes(rule, current)
    });
    if should_replace {
        *peak_window = Some(window);
        *peak_features = Some(features);
    }
}

impl Fold {
    fn apply(&mut self, slot: &Slot, tolerance: i64, rule: BehaviorRuleId) {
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
                    if self.consecutive_hits == 1 {
                        self.streak_peak_window = Some(slot.window);
                        self.streak_peak_features = Some(slot.features);
                    } else {
                        update_peak(
                            rule,
                            &mut self.streak_peak_window,
                            &mut self.streak_peak_features,
                            slot.window,
                            slot.features,
                        );
                    }
                }
                if self.consecutive_hits >= 2 {
                    let newly_active = self.state != Active;
                    self.state = Active;
                    let active_since = *self.active_since_window_end_ms.get_or_insert(end);
                    if newly_active || self.episode_active_since_ms != Some(active_since) {
                        self.episode_active_since_ms = Some(active_since);
                        self.episode_ended_at_ms = None;
                        self.episode_peak_consecutive_hits = self.consecutive_hits;
                        self.episode_peak_window = self.streak_peak_window.or(self.last_hit_window);
                        self.episode_peak_features =
                            self.streak_peak_features.or(self.last_hit_features);
                    } else {
                        self.episode_peak_consecutive_hits = self
                            .episode_peak_consecutive_hits
                            .max(self.consecutive_hits);
                        if slot.measured {
                            update_peak(
                                rule,
                                &mut self.episode_peak_window,
                                &mut self.episode_peak_features,
                                slot.window,
                                slot.features,
                            );
                        }
                    }
                }
            }
            SlotOutcome::CompleteMiss => {
                self.consecutive_hits = 0;
                self.streak_peak_window = None;
                self.streak_peak_features = None;
                if self.state == Active {
                    self.consecutive_misses += 1;
                    if self.consecutive_misses >= 3 {
                        self.state = Resolved;
                        self.active_since_window_end_ms = None;
                        self.episode_ended_at_ms = Some(end);
                    }
                }
            }
            SlotOutcome::Partial(_) => {
                self.consecutive_hits = 0;
                self.consecutive_misses = 0;
                self.streak_peak_window = None;
                self.streak_peak_features = None;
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

    pub fn record(&mut self, slot: Slot, tolerance: i64, rule: BehaviorRuleId) -> bool {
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
                        .apply(&self.slots.pop_front().unwrap(), tolerance, rule);
                    index -= 1;
                }
                self.slots.insert(index, Arc::new(slot));
            }
        }
        self.fold = self.prefix;
        for slot in &self.slots {
            self.fold.apply(slot, tolerance, rule);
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
            episode_active_since_ms: self.fold.episode_active_since_ms,
            episode_ended_at_ms: self.fold.episode_ended_at_ms.or_else(|| {
                self.fold
                    .episode_active_since_ms
                    .map(|_| self.fold.last_evaluated_window_end_ms)
            }),
            episode_peak_consecutive_hits: self.fold.episode_peak_consecutive_hits,
            episode_peak_window: self.fold.episode_peak_window,
            episode_peak_features: self.fold.episode_peak_features,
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
        let rule = BehaviorRuleId::SustainedUpload;
        for index in [0, 1, 2, 3, 4, 5, 7, 6] {
            assert!(history.record(slot(index, SlotOutcome::CompleteHit), 3 * MINUTE, rule));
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
        assert!(!history.record(slot(1, SlotOutcome::CompleteMiss), 3 * MINUTE, rule));
        assert!(history.record(slot(6, SlotOutcome::CompleteMiss), 3 * MINUTE, rule));
        assert_eq!(history.fold.consecutive_hits, 1);
        assert_eq!(history.fold.active_since_window_end_ms, Some(11 * MINUTE));
    }
}
