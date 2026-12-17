//! The single scheduler stages each publication outside the read lock. Readers
//! see either the previous tick or the entire corrected tick, never a prefix.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use netqmon_storage::behavior::rules::{
    STANDARD_WINDOW_DURATION_MS, is_coverage_complete_for_window,
};
use netqmon_storage::behavior::{
    BehaviorCompleteness, BehaviorCoverage, BehaviorFeatureSummary, BehaviorGroupKey,
    BehaviorReasonCode as Reason, BehaviorRuleId, BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, GatewayId};
use serde::Serialize;
use tokio::sync::mpsc;

use super::BehaviorConfig;
use super::history::{EpisodeMutation, diff_episode_mutations};
use super::metrics::BehaviorMetricsSnapshot;
use super::scheduler::{Abort, BehaviorTickEvaluation, BehaviorTickSink, WindowEvaluation};
use super::state_machine::{BehaviorLifecycleState, History, Slot, SlotOutcome};

pub(crate) const MAX_CLIENT_ITEMS: usize = 64;
pub(crate) const MAX_SUMMARY_ITEMS: usize = 8;
type Device = (GatewayId, DeviceId);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AvailabilityState {
    #[default]
    Disabled,
    UnsupportedBackend,
    NotReady,
    Ready,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ClientBehaviorSnapshot {
    pub availability_state: AvailabilityState,
    pub window: Option<BehaviorWindow>,
    pub coverage: Option<BehaviorCoverage>,
    pub computed_at_ms: Option<i64>,
    pub items: Vec<BehaviorItem>,
    pub truncated: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct BehaviorSummarySnapshot {
    pub availability_state: AvailabilityState,
    pub window: Option<BehaviorWindow>,
    pub coverage: Option<BehaviorCoverage>,
    pub computed_at_ms: Option<i64>,
    pub items: Vec<BehaviorItem>,
    pub active_count: usize,
    pub truncated: bool,
}

fn summary_state_rank(state: BehaviorLifecycleState) -> Option<u8> {
    match state {
        BehaviorLifecycleState::Active => Some(0),
        BehaviorLifecycleState::Observing => Some(1),
        BehaviorLifecycleState::Stale => Some(2),
        BehaviorLifecycleState::Resolved => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct BehaviorItem {
    pub behavior_id: BehaviorRuleId,
    pub rule_version: String,
    pub stable_group_id: String,
    pub state: BehaviorLifecycleState,
    pub consecutive_hits: u64,
    pub consecutive_misses: u64,
    pub active_since_window_end_ms: Option<i64>,
    pub last_evaluated_window_end_ms: i64,
    pub window: BehaviorWindow,
    pub group: BehaviorGroupKey,
    pub outcome: SlotOutcome,
    pub features: Option<BehaviorFeatureSummary>,
    pub last_hit_window: Option<BehaviorWindow>,
    pub last_hit_features: Option<BehaviorFeatureSummary>,
    pub coverage: BehaviorCoverage,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Key {
    pub(super) device: Device,
    pub(super) behavior_id: BehaviorRuleId,
    pub(super) stable_group_id: String,
    pub(super) rule_version: String,
}

impl Key {
    fn new(group: BehaviorGroupKey, behavior_id: BehaviorRuleId, version: &str) -> Self {
        let (device, stable_group_id) = match group {
            BehaviorGroupKey::Device(d) => ((d.gateway_id, d.device_id), "device".into()),
            BehaviorGroupKey::Port(p) => (
                (p.gateway_id, p.device_id),
                format!(
                    "port:{}:{}:{}",
                    p.client_ip.get(),
                    p.protocol,
                    p.client_port
                ),
            ),
        };
        Self {
            device,
            behavior_id,
            stable_group_id,
            rule_version: version.into(),
        }
    }

    fn item(&self, history: &History) -> BehaviorItem {
        let slot = history.latest();
        let fold = history.fold;
        BehaviorItem {
            behavior_id: self.behavior_id,
            rule_version: self.rule_version.clone(),
            stable_group_id: self.stable_group_id.clone(),
            state: fold.state,
            consecutive_hits: fold.consecutive_hits,
            consecutive_misses: fold.consecutive_misses,
            active_since_window_end_ms: fold.active_since_window_end_ms,
            last_evaluated_window_end_ms: fold.last_evaluated_window_end_ms,
            window: slot.window,
            group: slot.group,
            outcome: slot.outcome.clone(),
            features: slot.measured.then_some(slot.features),
            last_hit_window: fold.last_hit_window,
            last_hit_features: fold.last_hit_features,
            coverage: (*slot.coverage).clone(),
        }
    }
}

struct Latest {
    window: BehaviorWindow,
    coverage: Arc<BehaviorCoverage>,
    computed_at_ms: i64,
    skipped: Vec<Device>,
}

#[derive(Clone, Default)]
struct State {
    generation: u64,
    version: String,
    ready: bool,
    latest: Option<Arc<Latest>>,
    metrics: Option<BehaviorMetricsSnapshot>,
    entries: BTreeMap<Key, History>,
}

#[derive(Clone)]
pub(crate) struct BehaviorCacheHandle {
    inactive: AvailabilityState,
    history_retention_days: u32,
    shared: Option<Arc<RwLock<State>>>,
    demo: Option<Arc<DemoBehaviorCache>>,
}

/// Prebuilt cache contents for Demo Mode, which publishes synthetic ticks
/// instead of running the live scheduler over committed ingest writes.
pub(crate) struct DemoBehaviorCache {
    contents: RwLock<DemoBehaviorContents>,
}

#[derive(Clone)]
pub(crate) struct DemoBehaviorContents {
    pub(crate) window: BehaviorWindow,
    pub(crate) coverage: BehaviorCoverage,
    pub(crate) computed_at_ms: i64,
    pub(crate) items: Vec<BehaviorItem>,
}

impl DemoBehaviorCache {
    #[must_use]
    pub(crate) fn new(contents: DemoBehaviorContents) -> Arc<Self> {
        Arc::new(Self {
            contents: RwLock::new(contents),
        })
    }

    pub(crate) fn replace(&self, contents: DemoBehaviorContents) {
        *self
            .contents
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = contents;
    }

    fn contents(&self) -> DemoBehaviorContents {
        self.contents
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn snapshot_items(&self) -> Vec<BehaviorItem> {
        self.contents().items
    }

    fn item_device(item: &BehaviorItem) -> (GatewayId, DeviceId) {
        match item.group {
            BehaviorGroupKey::Device(group) => (group.gateway_id, group.device_id),
            BehaviorGroupKey::Port(group) => (group.gateway_id, group.device_id),
        }
    }

    fn summary_candidates(&self) -> Vec<BehaviorItem> {
        let contents = self.contents();
        let mut candidates: Vec<(u8, &BehaviorItem)> = contents
            .items
            .iter()
            .filter(|item| Self::item_device(item).1 != DeviceId::UNIDENTIFIED)
            .filter_map(|item| summary_state_rank(item.state).map(|rank| (rank, item)))
            .collect();
        candidates.sort_by(|(rank_a, item_a), (rank_b, item_b)| {
            rank_a
                .cmp(rank_b)
                .then_with(|| {
                    item_b
                        .last_evaluated_window_end_ms
                        .cmp(&item_a.last_evaluated_window_end_ms)
                })
                .then_with(|| item_b.consecutive_hits.cmp(&item_a.consecutive_hits))
                .then_with(|| item_a.behavior_id.cmp(&item_b.behavior_id))
                .then_with(|| Self::item_device(item_a).cmp(&Self::item_device(item_b)))
        });
        candidates
            .into_iter()
            .map(|(_, item)| item.clone())
            .collect()
    }
}

impl Default for BehaviorCacheHandle {
    fn default() -> Self {
        Self {
            inactive: AvailabilityState::default(),
            history_retention_days: super::DEFAULT_HISTORY_RETENTION_DAYS,
            shared: None,
            demo: None,
        }
    }
}

impl BehaviorCacheHandle {
    #[cfg(test)]
    pub(crate) fn unsupported() -> Self {
        Self {
            inactive: AvailabilityState::UnsupportedBackend,
            history_retention_days: super::DEFAULT_HISTORY_RETENTION_DAYS,
            shared: None,
            demo: None,
        }
    }

    /// Demo Mode publishes deterministic synthetic behavior results instead of
    /// running the live scheduler, which needs committed ingest events.
    pub(crate) fn demo(cache: Arc<DemoBehaviorCache>, history_retention_days: u32) -> Self {
        Self {
            inactive: AvailabilityState::Ready,
            history_retention_days,
            shared: None,
            demo: Some(cache),
        }
    }

    pub(crate) fn demo_cache(&self) -> Option<Arc<DemoBehaviorCache>> {
        self.demo.clone()
    }

    pub(crate) fn history_retention_days(&self) -> u32 {
        self.history_retention_days
    }

    pub(crate) fn is_unsupported_backend(&self) -> bool {
        self.shared.is_none()
            && self.demo.is_none()
            && self.inactive == AvailabilityState::UnsupportedBackend
    }

    pub(crate) fn is_disabled(&self) -> bool {
        self.shared.is_none() && self.demo.is_none() && self.inactive == AvailabilityState::Disabled
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn metrics_snapshot(&self) -> Option<BehaviorMetricsSnapshot> {
        self.shared
            .as_ref()?
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .metrics
    }

    /// Snapshot for a client that exists in SQLite control-plane metadata but
    /// has not yet been assigned an engine `DeviceId` / `GatewayId`.
    /// Preserves availability state and latest window coverage without
    /// querying `DeviceId::UNIDENTIFIED`.
    pub(crate) fn snapshot_for_untracked_client(&self) -> ClientBehaviorSnapshot {
        let mut snapshot = ClientBehaviorSnapshot {
            availability_state: self.inactive,
            window: None,
            coverage: None,
            computed_at_ms: None,
            items: Vec::new(),
            truncated: false,
        };
        if let Some(demo) = &self.demo {
            let contents = demo.contents();
            snapshot.availability_state = AvailabilityState::Ready;
            snapshot.window = Some(contents.window);
            snapshot.coverage = Some(contents.coverage);
            snapshot.computed_at_ms = Some(contents.computed_at_ms);
            return snapshot;
        }
        let Some(shared) = &self.shared else {
            return snapshot;
        };
        let state = shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(latest) = &state.latest else {
            return snapshot;
        };
        snapshot.window = Some(latest.window);
        snapshot.coverage = Some((*latest.coverage).clone());
        snapshot.computed_at_ms = Some(latest.computed_at_ms);
        if state.ready {
            snapshot.availability_state = AvailabilityState::Ready;
        }
        snapshot
    }

    // None selects all gateways without merging their histories. Always
    // prioritize active groups before capping.
    pub(crate) fn snapshot_for_client(
        &self,
        gateway_id: Option<GatewayId>,
        device_id: DeviceId,
    ) -> ClientBehaviorSnapshot {
        let mut snapshot = ClientBehaviorSnapshot {
            availability_state: self.inactive,
            window: None,
            coverage: None,
            computed_at_ms: None,
            items: Vec::new(),
            truncated: false,
        };
        if let Some(demo) = &self.demo {
            let contents = demo.contents();
            let mut items: Vec<BehaviorItem> = contents
                .items
                .into_iter()
                .filter(|item| {
                    let (gateway, device) = DemoBehaviorCache::item_device(item);
                    device == device_id && gateway_id.is_none_or(|id| id == gateway)
                })
                .collect();
            snapshot.availability_state = AvailabilityState::Ready;
            snapshot.window = Some(contents.window);
            snapshot.coverage = Some(contents.coverage);
            snapshot.computed_at_ms = Some(contents.computed_at_ms);
            snapshot.truncated = items.len() > MAX_CLIENT_ITEMS;
            items.truncate(MAX_CLIENT_ITEMS);
            snapshot.items = items;
            return snapshot;
        }
        let Some(shared) = &self.shared else {
            return snapshot;
        };
        let state = shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(latest) = &state.latest else {
            return snapshot;
        };
        let matches = |&(gateway, device): &Device| {
            device == device_id && gateway_id.is_none_or(|id| id == gateway)
        };
        let mut coverage = (*latest.coverage).clone();
        if latest.skipped.iter().any(matches) {
            coverage.completeness = BehaviorCompleteness::Partial;
            coverage.scan_partial = true;
            coverage
                .reason_codes
                .insert(Reason::BudgetCandidatesExceeded);
        }
        snapshot.window = Some(latest.window);
        snapshot.coverage = Some(coverage);
        snapshot.computed_at_ms = Some(latest.computed_at_ms);
        if state.ready {
            snapshot.availability_state = AvailabilityState::Ready;
            for active in [true, false] {
                for (key, history) in &state.entries {
                    if matches(&key.device)
                        && (history.fold.state == BehaviorLifecycleState::Active) == active
                    {
                        if snapshot.items.len() == MAX_CLIENT_ITEMS {
                            snapshot.truncated = true;
                            return snapshot;
                        }
                        snapshot.items.push(key.item(history));
                    }
                }
            }
        }
        snapshot
    }

    /// Bounded read-only summary across identified devices, hard-capped at
    /// `MAX_SUMMARY_ITEMS` (`8`), prioritizing `active` items in deterministic
    /// order and excluding `resolved` and `DeviceId::UNIDENTIFIED` entries.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn snapshot_summary(&self) -> BehaviorSummarySnapshot {
        self.snapshot_summary_bounded(Some(MAX_SUMMARY_ITEMS))
    }

    /// Returns all sorted summary candidates (already bounded by cache limit,
    /// excluding `resolved` and `DeviceId::UNIDENTIFIED`) so HTTP handlers can
    /// skip unresolvable SQLite clients before applying the `MAX_SUMMARY_ITEMS`
    /// cap without holding the cache read lock during SQLite lookups.
    pub(crate) fn snapshot_summary_candidates(&self) -> BehaviorSummarySnapshot {
        self.snapshot_summary_bounded(None)
    }

    fn snapshot_summary_bounded(&self, limit: Option<usize>) -> BehaviorSummarySnapshot {
        let mut snapshot = BehaviorSummarySnapshot {
            availability_state: self.inactive,
            window: None,
            coverage: None,
            computed_at_ms: None,
            items: Vec::new(),
            active_count: 0,
            truncated: false,
        };
        if let Some(demo) = &self.demo {
            let contents = demo.contents();
            let mut candidates = demo.summary_candidates();
            snapshot.availability_state = AvailabilityState::Ready;
            snapshot.window = Some(contents.window);
            snapshot.coverage = Some(contents.coverage);
            snapshot.computed_at_ms = Some(contents.computed_at_ms);
            snapshot.active_count = candidates
                .iter()
                .filter(|item| item.state == BehaviorLifecycleState::Active)
                .count();
            if let Some(max_items) = limit
                && candidates.len() > max_items
            {
                snapshot.truncated = true;
                candidates.truncate(max_items);
            }
            snapshot.items = candidates;
            return snapshot;
        }
        let Some(shared) = &self.shared else {
            return snapshot;
        };
        let state = shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(latest) = &state.latest else {
            return snapshot;
        };
        let mut coverage = (*latest.coverage).clone();
        if !latest.skipped.is_empty() {
            coverage.completeness = BehaviorCompleteness::Partial;
            coverage.scan_partial = true;
            coverage
                .reason_codes
                .insert(Reason::BudgetCandidatesExceeded);
        }
        snapshot.window = Some(latest.window);
        snapshot.coverage = Some(coverage);
        snapshot.computed_at_ms = Some(latest.computed_at_ms);
        if state.ready {
            snapshot.availability_state = AvailabilityState::Ready;
            let mut candidates: Vec<(u8, &Key, &History)> = state
                .entries
                .iter()
                .filter_map(|(key, history)| {
                    if key.device.1 == DeviceId::UNIDENTIFIED {
                        return None;
                    }
                    let rank = summary_state_rank(history.fold.state)?;
                    Some((rank, key, history))
                })
                .collect();
            snapshot.active_count = candidates
                .iter()
                .filter(|(_, _, history)| history.fold.state == BehaviorLifecycleState::Active)
                .count();
            candidates.sort_by(|(rank_a, key_a, hist_a), (rank_b, key_b, hist_b)| {
                rank_a
                    .cmp(rank_b)
                    .then_with(|| {
                        hist_b
                            .fold
                            .last_evaluated_window_end_ms
                            .cmp(&hist_a.fold.last_evaluated_window_end_ms)
                    })
                    .then_with(|| {
                        hist_b
                            .fold
                            .consecutive_hits
                            .cmp(&hist_a.fold.consecutive_hits)
                    })
                    .then_with(|| key_a.behavior_id.cmp(&key_b.behavior_id))
                    .then_with(|| key_a.device.cmp(&key_b.device))
                    .then_with(|| key_a.stable_group_id.cmp(&key_b.stable_group_id))
                    .then_with(|| key_a.rule_version.cmp(&key_b.rule_version))
            });
            if let Some(max_items) = limit
                && candidates.len() > max_items
            {
                snapshot.truncated = true;
                candidates.truncate(max_items);
            }
            snapshot.items = candidates
                .into_iter()
                .map(|(_, key, history)| key.item(history))
                .collect();
        }
        snapshot
    }
}

pub(crate) struct BehaviorCache {
    shared: Arc<RwLock<State>>,
    limit: usize,
    tolerance: i64,
    ttl: i64,
    history_retention_days: u32,
    history_tx: Option<mpsc::Sender<Vec<EpisodeMutation>>>,
}

impl BehaviorCache {
    pub fn new(config: &BehaviorConfig) -> Self {
        Self::new_inner(config, None)
    }

    pub(crate) fn with_history_channel(
        config: &BehaviorConfig,
        history_tx: mpsc::Sender<Vec<EpisodeMutation>>,
    ) -> Self {
        Self::new_inner(config, Some(history_tx))
    }

    fn new_inner(
        config: &BehaviorConfig,
        history_tx: Option<mpsc::Sender<Vec<EpisodeMutation>>>,
    ) -> Self {
        let cache = Self {
            shared: Arc::default(),
            limit: config.cache_limit(),
            tolerance: config.stale_tolerance_ms,
            ttl: config.cache_ttl_ms,
            history_retention_days: config.history_retention_days.clamp(1, 365),
            history_tx,
        };
        cache.switch_rule_version(config.rule_config.rule_version.clone());
        cache
    }

    pub fn handle(&self) -> BehaviorCacheHandle {
        BehaviorCacheHandle {
            inactive: AvailabilityState::NotReady,
            history_retention_days: self.history_retention_days,
            shared: Some(self.shared.clone()),
            demo: None,
        }
    }

    pub fn switch_rule_version(&self, version: String) {
        let mut state = self
            .shared
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *state = State {
            generation: state.generation + 1,
            version,
            ..State::default()
        };
    }

    #[allow(clippy::too_many_lines)]
    fn apply_window(
        &self,
        state: &mut State,
        evaluation: &mut WindowEvaluation,
        late: bool,
        metrics: &mut BehaviorMetricsSnapshot,
    ) {
        let output = &evaluation.output;
        let window = output.window;
        let end = window.to_ms();
        let coverage = Arc::new(output.coverage.clone());
        if coverage.reason_codes.contains(&Reason::NotReady) || self.limit == 0 {
            return;
        }
        let complete = is_coverage_complete_for_window(window, &coverage);
        evaluation.skipped.sort_unstable();
        let entries = &mut state.entries;
        // Update incumbents before choosing any eviction victim. TB-12 emits
        // records in group order and clears them on budget truncation.
        for (key, history) in &mut *entries {
            if evaluation.skipped.binary_search(&key.device).is_ok() {
                continue;
            }
            let group = history.latest().group;
            let record = output
                .records
                .binary_search_by_key(&group, |r| r.group)
                .ok()
                .map(|i| &output.records[i]);
            let outcome = if complete {
                if record.is_some_and(|r| r.rules.get(&key.behavior_id).is_some_and(|v| v.hit)) {
                    SlotOutcome::CompleteHit
                } else {
                    // Includes a disappeared port and a device below the
                    // necessary byte floor on a fully observed window.
                    SlotOutcome::CompleteMiss
                }
            } else if !late || evaluation.evaluated.contains(&key.device) || history.contains(end) {
                // Current non-skipped degraded windows always record Partial so
                // hit/miss streaks break cleanly; late partial re-evaluations
                // only update evaluated devices or existing slots.
                SlotOutcome::Partial(coverage.reason_codes.clone())
            } else {
                continue;
            };
            let changed = history.record(
                Slot {
                    window,
                    outcome,
                    group,
                    coverage: coverage.clone(),
                    features: record.map(|r| r.features).unwrap_or_default(),
                    measured: record.is_some(),
                },
                self.tolerance,
                key.behavior_id,
            );
            metrics.late_refolds += u64::from(late && changed);
        }
        if !complete {
            return;
        }
        // A negative verdict alone is not a behavior to display or retain.
        // Determine newcomers before eviction so a displaced incumbent cannot
        // re-enter as a new key in the same window.
        let mut incoming = BTreeMap::new();
        for record in &output.records {
            for (&rule, verdict) in &record.rules {
                if verdict.hit {
                    let key = Key::new(record.group, rule, &state.version);
                    if !entries.contains_key(&key)
                        && evaluation.skipped.binary_search(&key.device).is_err()
                    {
                        incoming.insert(key, record);
                    }
                }
            }
        }
        let mut eviction = None;
        for (key, record) in incoming {
            if entries.len() == self.limit {
                let ranked = eviction.get_or_insert_with(|| {
                    entries
                        .iter()
                        .map(|(k, h)| {
                            (
                                h.fold.state == BehaviorLifecycleState::Active,
                                h.fold.last_evaluated_window_end_ms,
                                k.clone(),
                            )
                        })
                        .collect::<BTreeSet<_>>()
                });
                // A replay of the same overflowing window must not churn the
                // retained suffix. Older corrections cannot displace newer data.
                let (active, oldest, first) = ranked.first().unwrap();
                if end < *oldest || (end == *oldest && (*active || &key <= first)) {
                    continue;
                }
                let (_, _, victim) = ranked.pop_first().unwrap();
                entries.remove(&victim);
                ranked.insert((false, end, key.clone()));
                metrics.cache_evictions += 1;
            }
            let mut history = History::default();
            history.record(
                Slot {
                    window,
                    outcome: SlotOutcome::CompleteHit,
                    group: record.group,
                    features: record.features,
                    measured: true,
                    coverage: coverage.clone(),
                },
                self.tolerance,
                key.behavior_id,
            );
            entries.insert(key, history);
            metrics.late_refolds += u64::from(late);
        }
    }
}

impl BehaviorTickSink for BehaviorCache {
    fn generation(&self) -> u64 {
        self.shared
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    fn publish(
        &self,
        mut tick: BehaviorTickEvaluation,
        metrics: &mut BehaviorMetricsSnapshot,
        check: impl Fn() -> Result<(), Abort>,
    ) -> Result<(), Abort> {
        let window = tick.current.output.window;
        let mut staged = *metrics;
        if tick.late.iter().chain([&tick.current]).any(|evaluation| {
            evaluation.output.records.iter().any(|record| {
                record
                    .rules
                    .values()
                    .any(|rule| rule.rule_version != tick.rule_version)
            })
        }) {
            return Err(Abort::Cancelled);
        }
        let mut next = {
            let state = self
                .shared
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if tick.generation != state.generation
                || tick.rule_version != state.version
                || window.duration_ms() != STANDARD_WINDOW_DURATION_MS
            {
                return Err(Abort::Cancelled);
            }
            state.clone()
        };
        let end = window.to_ms();
        if next
            .latest
            .as_ref()
            .is_some_and(|prior| prior.window.to_ms() > end)
        {
            if !tick
                .current
                .output
                .coverage
                .reason_codes
                .contains(&Reason::NotReady)
            {
                return Err(Abort::Cancelled);
            }
            // A backwards clock jump also resets the scheduler's minute ring.
            next.entries.clear();
            next.ready = false;
        }
        next.entries.retain(|_, h| {
            let age = end - h.fold.last_evaluated_window_end_ms;
            let expired = age >= self.ttl
                && (h.fold.state != BehaviorLifecycleState::Active || age > self.tolerance);
            staged.cache_evictions += u64::from(expired);
            !expired
        });
        for late in &mut tick.late {
            self.apply_window(&mut next, late, true, &mut staged);
        }
        for history in next.entries.values_mut() {
            staged.stale_transitions += u64::from(history.mark_stale(end, self.tolerance));
        }
        self.apply_window(&mut next, &mut tick.current, false, &mut staged);
        staged.cached_entries = next.entries.len();
        next.metrics = Some(staged);
        let coverage = tick.current.output.coverage;
        next.ready |= is_coverage_complete_for_window(window, &coverage);
        next.latest = Some(Arc::new(Latest {
            window,
            coverage: Arc::new(coverage),
            computed_at_ms: tick.computed_at_ms,
            skipped: tick.current.skipped,
        }));

        let mutations = {
            let mut state = self
                .shared
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.generation != tick.generation {
                return Err(Abort::Cancelled);
            }
            check()?;
            let mutations = self
                .history_tx
                .as_ref()
                .map(|_| diff_episode_mutations(&state.entries, &next.entries, tick.computed_at_ms))
                .unwrap_or_default();
            std::mem::swap(&mut *state, &mut next);
            mutations
        };
        if !mutations.is_empty()
            && let Some(tx) = &self.history_tx
            && tx.try_send(mutations).is_err()
        {
            tracing::warn!("behavior history persistence queue full; dropping episode update");
        }
        *metrics = staged;
        Ok(())
    }
}
