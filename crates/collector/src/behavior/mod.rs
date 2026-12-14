//! Bounded shadow analysis fed from committed ingest writes.
//!
//! On Local the single writer serializes commits, so the FIFO preserves commit
//! order. On `ClickHouse` the same runtime is fed from the batch only after the
//! `ClickHouse` write succeeds. Only the producer knows about the storage
//! backend; the worker never scans it.
//!
//! Set `NETQMON_TRAFFIC_BEHAVIOR_ENABLED=true` to opt in. Other settings
//! under the same prefix are `RULE_VERSION`, `TICK_INTERVAL_SECONDS`,
//! `TICK_DEADLINE_MS`, `MAX_CANDIDATES_PER_TICK`, `MAX_MEMORY_BYTES`,
//! `LATE_RECOMPUTE_MINUTES`, `STALE_TOLERANCE_MS`, `CACHE_TTL_MS`,
//! `MAX_CACHED_ENTRIES`, and `HISTORY_DAYS`.
//! A rule change starts a fresh worker generation with a new configuration.
pub(crate) mod cache;
mod cancel;
pub(crate) mod history;
pub(crate) mod metrics;
pub(crate) mod scheduler;
pub(crate) mod state_machine;
mod window;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use netqmon_storage::behavior::rules::BehaviorRuleConfig;
use netqmon_storage::engine::{BehaviorChange, TrafficEngine};
use tokio::sync::mpsc;

use crate::query_api::store::StoreQueries;
use crate::{CollectorState, unix_time_ms};
pub(crate) use cache::BehaviorCacheHandle;
pub(crate) use cancel::CancellationToken;
use metrics::Loss;
use scheduler::Scheduler;

const MINUTE: i64 = 60_000;
const MEMORY_LIMIT: u64 = 16 * 1024 * 1024;
const MAX_MEMORY_LIMIT: u64 = 256 * 1024 * 1024;
const CACHE_ENTRY_BYTES: u64 = 4096;
const QUEUE_DEPTH: usize = 16;
const HISTORY_QUEUE_DEPTH: usize = 32;
pub(crate) const DEFAULT_HISTORY_RETENTION_DAYS: u32 = 30;
const MAX_HISTORY_RETENTION_DAYS: u32 = 365;
const MAX_GATEWAY_BYTES: usize = 256;

#[derive(Clone)]
pub(crate) struct BehaviorConfig {
    pub enabled: bool,
    pub tick_interval: Duration,
    pub max_candidates_per_tick: usize,
    pub max_memory_bytes: u64,
    pub tick_deadline: Duration,
    pub late_recompute_minutes: u64,
    pub max_cached_entries: usize,
    pub stale_tolerance_ms: i64,
    pub cache_ttl_ms: i64,
    pub history_retention_days: u32,
    pub rule_config: BehaviorRuleConfig,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tick_interval: Duration::from_secs(60),
            max_candidates_per_tick: 32,
            max_memory_bytes: MEMORY_LIMIT,
            tick_deadline: Duration::from_millis(200),
            late_recompute_minutes: 2,
            max_cached_entries: 1024,
            stale_tolerance_ms: 3 * MINUTE,
            cache_ttl_ms: 30 * MINUTE,
            history_retention_days: DEFAULT_HISTORY_RETENTION_DAYS,
            rule_config: BehaviorRuleConfig::default(),
        }
    }
}

impl BehaviorConfig {
    pub(super) fn from_env() -> Self {
        let read = |key: &str| std::env::var(format!("NETQMON_TRAFFIC_BEHAVIOR_{key}")).ok();
        let number = |key, default: u64| read(key).and_then(|s| s.parse().ok()).unwrap_or(default);
        Self {
            enabled: matches!(read("ENABLED").as_deref(), Some("true" | "1")),
            tick_interval: Duration::from_secs(number("TICK_INTERVAL_SECONDS", 60).clamp(1, 3600)),
            tick_deadline: Duration::from_millis(number("TICK_DEADLINE_MS", 200).clamp(1, 60_000)),
            max_memory_bytes: number("MAX_MEMORY_BYTES", MEMORY_LIMIT).min(MAX_MEMORY_LIMIT),
            max_candidates_per_tick: usize::try_from(
                number("MAX_CANDIDATES_PER_TICK", 32).clamp(1, 32),
            )
            .unwrap(),
            late_recompute_minutes: number("LATE_RECOMPUTE_MINUTES", 2).min(2),
            max_cached_entries: usize::try_from(number("MAX_CACHED_ENTRIES", 1024).clamp(1, 1024))
                .unwrap(),
            stale_tolerance_ms: i64::try_from(number("STALE_TOLERANCE_MS", 180_000))
                .unwrap_or(i64::MAX),
            cache_ttl_ms: i64::try_from(number("CACHE_TTL_MS", 1_800_000)).unwrap_or(i64::MAX),
            history_retention_days: u32::try_from(
                number("HISTORY_DAYS", u64::from(DEFAULT_HISTORY_RETENTION_DAYS))
                    .clamp(1, u64::from(MAX_HISTORY_RETENTION_DAYS)),
            )
            .unwrap(),
            rule_config: rule_config_from_version(read("RULE_VERSION").as_deref()),
        }
    }

    // Reserve up to a quarter for six shared slots per key, the staged
    // replacement, both tree indexes, skipped identities and allocator overhead.
    fn cache_limit(&self) -> usize {
        self.max_cached_entries
            .min(1024)
            .min(usize::try_from(self.max_memory_bytes / 4 / CACHE_ENTRY_BYTES).unwrap_or(1024))
    }

    // Reserve space for the queue, one producer and one receiver. Power-of-two
    // limit bounds Vec growth even for a single write with many COW transfers.
    fn event_limit(&self) -> usize {
        let per_batch = self.max_memory_bytes / 4 / (QUEUE_DEPTH as u64 + 2);
        let count = per_batch / size_of::<BehaviorChange>() as u64;
        usize::try_from(count.next_power_of_two() / 2).unwrap_or(0)
    }
}

fn now_ms() -> i64 {
    i64::try_from(unix_time_ms()).unwrap_or(i64::MAX)
}

pub(crate) fn rule_config_from_version(value: Option<&str>) -> BehaviorRuleConfig {
    match value.map(str::trim) {
        Some("tb-v1") => BehaviorRuleConfig::default(),
        None | Some("" | "tb-v2") => BehaviorRuleConfig::tb_v2(),
        Some(other) => {
            tracing::warn!(
                rule_version = other,
                "unknown NETQMON_TRAFFIC_BEHAVIOR_RULE_VERSION; defaulting to tb-v2"
            );
            BehaviorRuleConfig::tb_v2()
        }
    }
}

pub(crate) struct Batch {
    gateway: Arc<str>,
    events: Vec<BehaviorChange>,
}

pub(crate) struct Handoff {
    sender: mpsc::Sender<Batch>,
    limit: usize,
    loss: Arc<Loss>,
}

impl Handoff {
    pub(crate) fn channel(config: &BehaviorConfig) -> (Self, mpsc::Receiver<Batch>) {
        let (sender, receiver) = mpsc::channel(QUEUE_DEPTH);
        (
            Self {
                sender,
                limit: config.event_limit(),
                loss: Arc::default(),
            },
            receiver,
        )
    }

    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    /// Records a committed batch whose contribution feed could not be
    /// reconstructed. Consumers invalidate the covered minutes instead of
    /// treating the gap as an observed miss.
    pub(super) fn record_loss(&self, count: u64, through_ms: i64) {
        self.loss.record(count, through_ms);
    }

    /// Hands off a contribution batch reconstructed from a committed telemetry
    /// write on another backend (for example `ClickHouse`). The event identity
    /// and scope rules are the same ones the Local journal tap applies.
    pub(super) fn send_clickhouse(
        &self,
        gateway: &str,
        changes: netqmon_storage::engine::BehaviorChanges,
    ) {
        self.send(gateway, changes, true);
    }

    fn send(
        &self,
        gateway: &str,
        changes: netqmon_storage::engine::BehaviorChanges,
        committed: bool,
    ) {
        if changes.count == 0 {
            return;
        }
        if !committed
            || changes.count != changes.events.len() as u64
            || gateway.len() > MAX_GATEWAY_BYTES
            || self
                .sender
                .try_send(Batch {
                    gateway: gateway.into(),
                    events: changes.events,
                })
                .is_err()
        {
            self.loss.record(changes.count, changes.latest_ms);
        }
    }
}

pub(super) fn write<T, E>(
    handoff: Option<&Handoff>,
    store: &Mutex<StoreQueries>,
    gateway: &str,
    operation: impl FnOnce(&mut TrafficEngine) -> Result<T, E>,
) -> Result<T, E> {
    let mut guard = store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(handoff) = handoff else {
        return operation(&mut guard.backend);
    };
    let (result, changes) = guard
        .backend
        .capture_behavior_changes(handoff.limit, operation);
    drop(guard);
    // SQLite metadata can fail after journal admission. Never publish such
    // a batch or trust its subsequent duplicate to reconstruct the deltas.
    if let Some(changes) = changes {
        handoff.send(gateway, changes, result.is_ok());
    } else {
        handoff.loss.record(1, now_ms());
    }
    result
}

pub(super) struct Worker {
    pub(super) cancel: CancellationToken,
    pub(super) task: tokio::task::JoinHandle<()>,
    pub(super) persister: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(test)]
pub(super) fn start(config: BehaviorConfig) -> (BehaviorCacheHandle, Option<(Handoff, Worker)>) {
    start_inner(config, None)
}

pub(super) fn start_with_history(
    config: BehaviorConfig,
    state: CollectorState,
) -> (BehaviorCacheHandle, Option<(Handoff, Worker)>) {
    start_inner(config, Some(state))
}

fn start_inner(
    mut config: BehaviorConfig,
    persist_state: Option<CollectorState>,
) -> (BehaviorCacheHandle, Option<(Handoff, Worker)>) {
    if !config.enabled {
        return (BehaviorCacheHandle::default(), None);
    }
    config.max_memory_bytes = config.max_memory_bytes.min(MAX_MEMORY_LIMIT);
    config.max_candidates_per_tick = config.max_candidates_per_tick.clamp(1, 32);
    config.late_recompute_minutes = config.late_recompute_minutes.min(2);
    config.tick_interval = config.tick_interval.max(Duration::from_millis(1));
    config.history_retention_days = config
        .history_retention_days
        .clamp(1, MAX_HISTORY_RETENTION_DAYS);
    let (handoff, receiver) = Handoff::channel(&config);
    let cancel = CancellationToken::new();
    let (sink, persister) = if let Some(state) = persist_state {
        let (tx, rx) = mpsc::channel(HISTORY_QUEUE_DEPTH);
        let persister =
            history::spawn_persister(state, rx, config.history_retention_days, cancel.clone());
        (
            cache::BehaviorCache::with_history_channel(&config, tx),
            Some(persister),
        )
    } else {
        (cache::BehaviorCache::new(&config), None)
    };
    let handle = sink.handle();
    let scheduler = Scheduler::new(config, now_ms(), handoff.loss.clone(), cancel.clone());
    let task = tokio::spawn(scheduler.run(receiver, sink));
    (
        handle,
        Some((
            handoff,
            Worker {
                cancel,
                task,
                persister,
            },
        )),
    )
}
