//! Asynchronous, lock-isolated persistence of confirmed traffic behavior episodes.
//!
//! Only episodes that reach `Active` are persisted (never single-window `Observing`
//! noise). Writes are handed off over a bounded non-blocking channel after each
//! cache swap so storage latency can never stall telemetry ingest or tick deadlines.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use netqmon_storage::behavior::rules::STANDARD_WINDOW_DURATION_MS;
use netqmon_storage::behavior::{
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorRuleId, BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, DictionaryKind, GatewayId};
use netqmon_storage::query::lock_for_query;
use netqmon_storage::{BehaviorEpisodeRecord, Storage};
use tokio::sync::mpsc;

use crate::CollectorState;

use super::cache::Key;
use super::state_machine::{BehaviorLifecycleState, History};
use super::{CancellationToken, now_ms};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const PRUNE_INTERVAL: Duration = Duration::from_secs(3_600);
const MAX_IDENTITY_CACHE: usize = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct EpisodeSnapshot {
    pub active_since_ms: i64,
    pub state: BehaviorLifecycleState,
    pub group: BehaviorGroupKey,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub last_evaluated_window_end_ms: i64,
    pub peak_consecutive_hits: u64,
    pub peak_window: BehaviorWindow,
    pub peak_features: BehaviorFeatureSummary,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PendingEpisode {
    pub device: (GatewayId, DeviceId),
    pub behavior_id: BehaviorRuleId,
    pub stable_group_id: String,
    pub rule_version: String,
    pub active_since_ms: i64,
    pub group: BehaviorGroupKey,
    pub state: BehaviorLifecycleState,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub last_evaluated_window_end_ms: i64,
    pub peak_consecutive_hits: u64,
    pub peak_window: BehaviorWindow,
    pub peak_features: BehaviorFeatureSummary,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RetractedEpisode {
    pub device: (GatewayId, DeviceId),
    pub behavior_id: BehaviorRuleId,
    pub stable_group_id: String,
    pub rule_version: String,
    pub active_since_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum EpisodeMutation {
    Upsert(PendingEpisode),
    Retract(RetractedEpisode),
}

fn behavior_rule_str(rule: BehaviorRuleId) -> &'static str {
    match rule {
        BehaviorRuleId::MultiPeerUpload => "multi_peer_upload",
        BehaviorRuleId::SustainedUpload => "sustained_upload",
        BehaviorRuleId::SustainedDownload => "sustained_download",
        BehaviorRuleId::SustainedBidirectional => "sustained_bidirectional",
        BehaviorRuleId::DeviceMultiPeerUpload => "device_multi_peer_upload",
    }
}

fn lifecycle_state_str(state: BehaviorLifecycleState) -> &'static str {
    match state {
        BehaviorLifecycleState::Observing => "observing",
        BehaviorLifecycleState::Active => "active",
        BehaviorLifecycleState::Resolved => "resolved",
        BehaviorLifecycleState::Stale => "stale",
    }
}

fn extract_episode(history: &History) -> Option<EpisodeSnapshot> {
    let fold = history.fold;
    let active_since_ms = fold.episode_active_since_ms?;
    if !matches!(
        fold.state,
        BehaviorLifecycleState::Active
            | BehaviorLifecycleState::Resolved
            | BehaviorLifecycleState::Stale
    ) {
        return None;
    }
    let peak_window = fold
        .episode_peak_window
        .or(fold.last_hit_window)
        .unwrap_or_else(|| history.latest().window);
    let peak_features = fold
        .episode_peak_features
        .or(fold.last_hit_features)
        .unwrap_or_default();
    let started_at_ms = active_since_ms.saturating_sub(STANDARD_WINDOW_DURATION_MS);
    Some(EpisodeSnapshot {
        active_since_ms,
        state: fold.state,
        group: history.latest().group,
        started_at_ms,
        ended_at_ms: fold.episode_ended_at_ms,
        last_evaluated_window_end_ms: fold.last_evaluated_window_end_ms,
        peak_consecutive_hits: fold.episode_peak_consecutive_hits,
        peak_window,
        peak_features,
    })
}

pub(super) fn diff_episode_mutations(
    previous: &BTreeMap<Key, History>,
    next: &BTreeMap<Key, History>,
    updated_at_ms: i64,
) -> Vec<EpisodeMutation> {
    let mut mutations = Vec::new();
    for (key, next_history) in next {
        if key.device.1 == DeviceId::UNIDENTIFIED {
            continue;
        }
        let prev_ep = previous.get(key).and_then(extract_episode);
        let next_ep = extract_episode(next_history);
        match (prev_ep, next_ep) {
            (Some(prev), None) if next_history.fold.state == BehaviorLifecycleState::Observing => {
                // Late refold invalidated an activation back to Observing.
                mutations.push(EpisodeMutation::Retract(RetractedEpisode {
                    device: key.device,
                    behavior_id: key.behavior_id,
                    stable_group_id: key.stable_group_id.clone(),
                    rule_version: key.rule_version.clone(),
                    active_since_ms: prev.active_since_ms,
                    updated_at_ms,
                }));
            }
            (prev, Some(curr)) => {
                if let Some(prev) = &prev
                    && prev.active_since_ms != curr.active_since_ms
                    && prev.state == BehaviorLifecycleState::Active
                {
                    // Close out the prior episode if a replacement started immediately.
                    mutations.push(EpisodeMutation::Upsert(PendingEpisode {
                        device: key.device,
                        behavior_id: key.behavior_id,
                        stable_group_id: key.stable_group_id.clone(),
                        rule_version: key.rule_version.clone(),
                        active_since_ms: prev.active_since_ms,
                        group: prev.group,
                        state: BehaviorLifecycleState::Resolved,
                        started_at_ms: prev.started_at_ms,
                        ended_at_ms: Some(prev.last_evaluated_window_end_ms),
                        last_evaluated_window_end_ms: prev.last_evaluated_window_end_ms,
                        peak_consecutive_hits: prev.peak_consecutive_hits,
                        peak_window: prev.peak_window,
                        peak_features: prev.peak_features,
                        updated_at_ms,
                    }));
                }
                if prev.as_ref() != Some(&curr) {
                    mutations.push(EpisodeMutation::Upsert(PendingEpisode {
                        device: key.device,
                        behavior_id: key.behavior_id,
                        stable_group_id: key.stable_group_id.clone(),
                        rule_version: key.rule_version.clone(),
                        active_since_ms: curr.active_since_ms,
                        group: curr.group,
                        state: curr.state,
                        started_at_ms: curr.started_at_ms,
                        ended_at_ms: curr.ended_at_ms,
                        last_evaluated_window_end_ms: curr.last_evaluated_window_end_ms,
                        peak_consecutive_hits: curr.peak_consecutive_hits,
                        peak_window: curr.peak_window,
                        peak_features: curr.peak_features,
                        updated_at_ms,
                    }));
                }
            }
            _ => {}
        }
    }
    mutations
}

fn resolve_device_identity(
    state: &CollectorState,
    device: (GatewayId, DeviceId),
    cache: &mut HashMap<(GatewayId, DeviceId), (String, Vec<u8>)>,
) -> Option<(String, Vec<u8>)> {
    if let Some(cached) = cache.get(&device) {
        return Some(cached.clone());
    }
    let resolved = {
        let query = state.query();
        if let Some(clickhouse) = query.storage.clickhouse_storage() {
            let id = i64::try_from(device.1.0).ok()?;
            let clients = clickhouse.behavior_clients(&[id]).ok()?;
            clients.into_iter().find_map(|client| {
                let key = (
                    GatewayId(netqmon_storage::clickhouse::behavior_gateway_id(
                        &client.gateway_id,
                    )),
                    DeviceId(netqmon_storage::clickhouse::behavior_device_id(&client.mac)),
                );
                (key == device && !client.mac.is_empty()).then_some((client.gateway_id, client.mac))
            })
        } else {
            drop(query);
            let traffic_queries = state.traffic_queries.as_ref()?;
            let queries = lock_for_query(traffic_queries).ok()?;
            let (gateway_str, mac) = queries.backend.device_identity(device.1)?;
            if queries
                .backend
                .dictionary_id(DictionaryKind::Gateway, gateway_str)
                != Some(device.0.0)
            {
                return None;
            }
            Some((gateway_str.to_owned(), mac.to_vec()))
        }
    };
    if let Some(identity) = resolved {
        if cache.len() >= MAX_IDENTITY_CACHE {
            cache.clear();
        }
        cache.insert(device, identity.clone());
        return Some(identity);
    }
    None
}

pub(crate) fn apply_mutations_blocking(
    state: &CollectorState,
    mutations: &[EpisodeMutation],
    identity_cache: &mut HashMap<(GatewayId, DeviceId), (String, Vec<u8>)>,
) {
    for mutation in mutations {
        match mutation {
            EpisodeMutation::Upsert(ep) => {
                let Some((gateway_id, device_mac)) =
                    resolve_device_identity(state, ep.device, identity_cache)
                else {
                    continue;
                };
                let (group_kind, client_ip, protocol, client_port) = match ep.group {
                    BehaviorGroupKey::Device(_) => ("device".to_owned(), None, None, None),
                    BehaviorGroupKey::Port(port) => (
                        "port".to_owned(),
                        Some(port.client_ip.get().to_string()),
                        Some(port.protocol),
                        Some(port.client_port),
                    ),
                };
                let Ok(peak_evidence_json) = serde_json::to_string(&ep.peak_features) else {
                    continue;
                };
                let record = BehaviorEpisodeRecord {
                    gateway_id,
                    device_mac,
                    behavior_id: behavior_rule_str(ep.behavior_id).to_owned(),
                    stable_group_id: ep.stable_group_id.clone(),
                    rule_version: ep.rule_version.clone(),
                    active_since_window_end_ms: ep.active_since_ms,
                    group_kind,
                    client_ip,
                    protocol,
                    client_port,
                    state: lifecycle_state_str(ep.state).to_owned(),
                    started_at_ms: ep.started_at_ms,
                    ended_at_ms: ep.ended_at_ms,
                    last_evaluated_window_end_ms: ep.last_evaluated_window_end_ms,
                    peak_consecutive_hits: ep.peak_consecutive_hits,
                    peak_window_from_ms: ep.peak_window.from_ms(),
                    peak_window_to_ms: ep.peak_window.to_ms(),
                    peak_evidence_json,
                    updated_at_ms: ep.updated_at_ms,
                };
                if let Err(error) = state.lock().storage.upsert_behavior_episode(&record) {
                    tracing::warn!(%error, behavior_id = %record.behavior_id, "failed to persist behavior episode");
                }
            }
            EpisodeMutation::Retract(retract) => {
                let Some((gateway_id, device_mac)) =
                    resolve_device_identity(state, retract.device, identity_cache)
                else {
                    continue;
                };
                if let Err(error) = state.lock().storage.retract_behavior_episode(
                    &gateway_id,
                    &device_mac,
                    behavior_rule_str(retract.behavior_id),
                    &retract.stable_group_id,
                    &retract.rule_version,
                    retract.active_since_ms,
                    retract.updated_at_ms,
                ) {
                    tracing::warn!(%error, "failed to retract behavior episode");
                }
            }
        }
    }
}

pub(crate) fn spawn_persister(
    state: CollectorState,
    mut receiver: mpsc::Receiver<Vec<EpisodeMutation>>,
    retention_days: u32,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut identity_cache = HashMap::<(GatewayId, DeviceId), (String, Vec<u8>)>::new();
        let mut prune_timer = tokio::time::interval(PRUNE_INTERVAL);
        prune_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let retention_ms = i64::from(retention_days.clamp(1, 365)).saturating_mul(DAY_MS);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                _ = prune_timer.tick() => {
                    let cutoff_ms = now_ms().saturating_sub(retention_ms);
                    let prune_state = state.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut inner = prune_state.lock();
                        if matches!(&inner.storage, Storage::Sqlite(_))
                            && let Err(error) = inner.storage.prune_behavior_episodes(cutoff_ms)
                        {
                            tracing::warn!(%error, "failed to prune expired behavior episodes");
                        }
                    })
                    .await;
                }
                batch = receiver.recv() => {
                    let Some(mutations) = batch else { break };
                    if mutations.is_empty() {
                        continue;
                    }
                    let persist_state = state.clone();
                    let mut cache = std::mem::take(&mut identity_cache);
                    match tokio::task::spawn_blocking(move || {
                        apply_mutations_blocking(&persist_state, &mutations, &mut cache);
                        cache
                    })
                    .await
                    {
                        Ok(cache) => identity_cache = cache,
                        Err(error) => tracing::warn!(%error, "behavior history persistence task failed"),
                    }
                }
            }
        }
    })
}
