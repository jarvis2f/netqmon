use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::time::Duration;

use netqmon_storage::query::TimeWindow;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::client::{self, SendOutcome, build_payload};
use super::snapshot::{self, MAX_REPORTED_ITEMS, RecognitionAggregate};
use super::state::RecognitionReportingState;
use crate::CollectorState;
use crate::query_api::store::StoreQueries;

pub(crate) const STATE_KEY: &str = "recognition_reporting";
const TICK: Duration = Duration::from_secs(15 * 60);
const MANUAL_COOLDOWN_MS: u64 = 60_000;
const MAX_RETRIES: u32 = 3;
const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;

#[derive(Debug)]
enum ReportScan {
    Items,
    Empty,
    /// The scan stopped at its budget deadline before producing items, so a
    /// later attempt may still find reportable rows.
    DeadlineEmpty,
}

impl ReportScan {
    fn from_aggregate(aggregate: &RecognitionAggregate) -> Self {
        if !aggregate.domains.is_empty() || !aggregate.ndpi.is_empty() {
            Self::Items
        } else if aggregate.deadline_hit {
            Self::DeadlineEmpty
        } else {
            Self::Empty
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ManualStartError {
    Running,
    Cooldown,
    Storage(String),
}

pub(crate) struct ReportingCoordinator {
    gate: Mutex<()>,
    http: reqwest::Client,
    attempts: AtomicU32,
    retry_after_ms: AtomicU64,
    active: AtomicBool,
}

#[derive(Default)]
pub(crate) struct CoordinatorSlot(std::sync::Mutex<Option<Arc<ReportingCoordinator>>>);

fn cloud_api_url() -> String {
    std::env::var("NETQMON_CLOUD_API_URL")
        .unwrap_or_else(|_| "https://netqmon.com".to_owned())
        .trim_end_matches('/')
        .to_owned()
}

#[must_use]
pub(crate) fn last_complete_utc_day(now_ms: u64) -> (u64, u64) {
    let day_ms = 24 * HOUR_MS;
    let end = now_ms - (now_ms % day_ms);
    (end - day_ms, end)
}

#[must_use]
pub(crate) fn auto_window(now_ms: u64) -> TimeWindow {
    let (start, end) = last_complete_utc_day(now_ms);
    TimeWindow {
        from_ms: to_i64(start),
        to_ms: to_i64(end),
    }
}

#[must_use]
pub(crate) fn manual_window(now_ms: u64) -> TimeWindow {
    TimeWindow {
        from_ms: to_i64(now_ms.saturating_sub(DAY_MS)),
        to_ms: to_i64(now_ms),
    }
}

#[must_use]
pub(crate) fn next_run_at(now_ms: u64, offset_secs: u64) -> u64 {
    let (_, day_end) = last_complete_utc_day(now_ms);
    day_end.saturating_add(offset_secs.saturating_mul(1000))
}

#[must_use]
pub(crate) fn backoff_delay(attempts: u32) -> Duration {
    match attempts {
        0 | 1 => Duration::from_secs(15 * 60),
        2 => Duration::from_secs(60 * 60),
        _ => Duration::from_secs(4 * 60 * 60),
    }
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn load_state(state: &CollectorState) -> Result<RecognitionReportingState, String> {
    let raw = {
        let query = state.query();
        query
            .storage
            .load_setting(STATE_KEY)
            .map_err(|error| error.to_string())?
    };
    Ok(raw
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default())
}

fn save_state(
    state: &CollectorState,
    value: &RecognitionReportingState,
    now_ms: u64,
) -> Result<(), String> {
    let encoded = serde_json::to_string(value).map_err(|error| error.to_string())?;
    let mut inner = state.lock();
    inner
        .storage
        .save_setting(STATE_KEY, &encoded, now_ms)
        .map_err(|error| error.to_string())
}

fn edition_and_rule(state: &CollectorState) -> (String, Option<String>) {
    match state.license.status() {
        Ok(status) => (status.edition, status.rule_version),
        Err(_) => ("community".to_owned(), None),
    }
}

fn status_value(value: &RecognitionReportingState, now_ms: u64, retry_after_ms: u64) -> Value {
    let mut next = next_run_at(now_ms, value.report_offset_secs);
    if value.last_window_end >= next_run_at(now_ms, 0) {
        next = next.saturating_add(DAY_MS);
    }
    if retry_after_ms > next {
        next = retry_after_ms;
    }
    json!({
        "enabled": value.enabled,
        "last_attempt_at": value.last_attempt_at,
        "last_success_at": value.last_success_at,
        "last_result": value.last_result,
        "last_error": value.last_error,
        "last_window_start": value.last_window_start,
        "last_window_end": value.last_window_end,
        "next_run_at": next,
        "running": value.running,
        "reported_domains": value.reported_domains.len(),
        "reported_ndpi": value.reported_ndpi.len(),
    })
}

impl ReportingCoordinator {
    fn new() -> Self {
        Self {
            gate: Mutex::new(()),
            http: reqwest::Client::new(),
            attempts: AtomicU32::new(0),
            retry_after_ms: AtomicU64::new(0),
            active: AtomicBool::new(false),
        }
    }

    pub(crate) fn status(&self, state: &CollectorState) -> Result<Value, String> {
        let now_ms = crate::http_ingest::unix_time_ms();
        let mut value = load_state(state)?;
        value.prune(now_ms);
        Ok(status_value(
            &value,
            now_ms,
            self.retry_after_ms.load(Ordering::Relaxed),
        ))
    }

    pub(crate) fn set_enabled(&self, state: &CollectorState, enabled: bool) -> Result<(), String> {
        let now_ms = crate::http_ingest::unix_time_ms();
        let mut value = load_state(state)?;
        value.enabled = enabled;
        if !enabled {
            value.running = false;
        }
        save_state(state, &value, now_ms)
    }

    pub(crate) async fn start_manual(
        self: &Arc<Self>,
        state: &CollectorState,
    ) -> Result<String, ManualStartError> {
        if self.active.swap(true, Ordering::SeqCst) {
            return Err(ManualStartError::Running);
        }
        let outcome = self.start_manual_inner(state).await;
        if outcome.is_err() {
            self.active.store(false, Ordering::SeqCst);
        }
        outcome
    }

    async fn start_manual_inner(
        self: &Arc<Self>,
        state: &CollectorState,
    ) -> Result<String, ManualStartError> {
        let now_ms = crate::http_ingest::unix_time_ms();
        let mut value = load_state(state).map_err(ManualStartError::Storage)?;
        if value.running {
            return Err(ManualStartError::Running);
        }
        if now_ms.saturating_sub(value.last_manual_at) < MANUAL_COOLDOWN_MS {
            return Err(ManualStartError::Cooldown);
        }
        let report_id = uuid::Uuid::new_v4().to_string();
        value.running = true;
        value.last_attempt_at = now_ms;
        value.last_manual_at = now_ms;
        save_state(state, &value, now_ms).map_err(ManualStartError::Storage)?;

        let coordinator = Arc::clone(self);
        let state = state.clone();
        let spawned_id = report_id.clone();
        tokio::spawn(async move {
            coordinator
                .run_cycle(&state, true, spawned_id, manual_window(now_ms))
                .await;
        });
        Ok(report_id)
    }

    async fn run_cycle(
        &self,
        state: &CollectorState,
        manual: bool,
        report_id: String,
        window: TimeWindow,
    ) {
        self.run_cycle_inner(state, manual, report_id, window).await;
        self.active.store(false, Ordering::SeqCst);
    }

    async fn run_cycle_inner(
        &self,
        state: &CollectorState,
        manual: bool,
        report_id: String,
        window: TimeWindow,
    ) {
        let _guard = self.gate.lock().await;
        let now_ms = crate::http_ingest::unix_time_ms();
        let mut value = match load_state(state) {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, "recognition reporting state unreadable");
                return;
            }
        };
        value.running = true;
        value.last_attempt_at = now_ms;
        if save_state(state, &value, now_ms).is_err() {
            return;
        }

        let aggregate = match collect_aggregate(state, window).await {
            Ok(aggregate) => aggregate,
            Err(error) => {
                tracing::warn!(%error, "recognition snapshot failed");
                value.running = false;
                value.last_result = "error".to_owned();
                value.last_error = Some(error);
                let _ = save_state(state, &value, now_ms);
                return;
            }
        };

        let mut filtered = aggregate;
        if !manual {
            value.filter_automatic(&mut filtered.domains, &mut filtered.ndpi, now_ms);
        }
        let scan = ReportScan::from_aggregate(&filtered);
        if !matches!(scan, ReportScan::Items) {
            tracing::info!(
                scan = ?scan,
                coverage_from = filtered.coverage_from,
                truncated = filtered.truncated,
                deadline_hit = filtered.deadline_hit,
                window_start_ms = window.from_ms,
                window_end_ms = window.to_ms,
                "recognition report has no items"
            );
            self.finish_non_item_scan(scan, manual, window, now_ms, &mut value);
            let _ = save_state(state, &value, now_ms);
            return;
        }

        let (edition, rule_version) = edition_and_rule(state);
        let payload = build_payload(
            report_id.clone(),
            window,
            &filtered,
            now_ms,
            edition,
            rule_version,
        );
        let outcome = client::send(&self.http, &cloud_api_url(), &payload).await;
        let after = crate::http_ingest::unix_time_ms();
        value.running = false;
        let uploaded = matches!(outcome, SendOutcome::Accepted | SendOutcome::Duplicate);
        self.apply_send_outcome(&mut value, manual, window, after, outcome);
        if uploaded {
            let (reported_domains, reported_ndpi) = uploaded_items(&filtered);
            value.record_reported(&reported_domains, &reported_ndpi, after);
            tracing::info!(
                domains = filtered.domains.len(),
                ndpi = filtered.ndpi.len(),
                "recognition report accepted"
            );
        }
        let _ = save_state(state, &value, after);
    }

    /// Apply one send result. Manual runs never advance the automatic
    /// checkpoint, clear its pending report or touch its retry backoff.
    fn apply_send_outcome(
        &self,
        value: &mut RecognitionReportingState,
        manual: bool,
        window: TimeWindow,
        after: u64,
        outcome: SendOutcome,
    ) {
        match outcome {
            SendOutcome::Accepted | SendOutcome::Duplicate => {
                value.last_result = "sent".to_owned();
                value.last_success_at = after;
                value.last_error = None;
                if !manual {
                    value.last_window_start = window_start_ms(window);
                    value.last_window_end = window_end_ms(window);
                    value.pending_report_id = None;
                    self.attempts.store(0, Ordering::Relaxed);
                    self.retry_after_ms.store(0, Ordering::Relaxed);
                }
            }
            SendOutcome::RateLimited => {
                value.last_result = "error".to_owned();
                value.last_error = Some("cloud rate limit reached".to_owned());
                if !manual {
                    value.pending_report_id = None;
                    value.last_window_end = window_end_ms(window);
                    self.attempts.store(0, Ordering::Relaxed);
                    self.retry_after_ms.store(0, Ordering::Relaxed);
                }
            }
            SendOutcome::Rejected(message) => {
                value.last_result = "error".to_owned();
                value.last_error = Some(message);
                if !manual {
                    value.pending_report_id = None;
                    value.last_window_end = window_end_ms(window);
                    self.attempts.store(0, Ordering::Relaxed);
                    self.retry_after_ms.store(0, Ordering::Relaxed);
                }
            }
            SendOutcome::Retryable(message) => {
                value.last_result = "error".to_owned();
                value.last_error = Some(message);
                if !manual {
                    let attempts = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    if attempts > MAX_RETRIES {
                        value.pending_report_id = None;
                        value.last_window_end = window_end_ms(window);
                        self.attempts.store(0, Ordering::Relaxed);
                        self.retry_after_ms.store(0, Ordering::Relaxed);
                    } else {
                        self.retry_after_ms.store(
                            after.saturating_add(backoff_delay(attempts).as_millis() as u64),
                            Ordering::Relaxed,
                        );
                    }
                }
            }
        }
    }

    fn finish_non_item_scan(
        &self,
        scan: ReportScan,
        manual: bool,
        window: TimeWindow,
        now_ms: u64,
        value: &mut RecognitionReportingState,
    ) {
        value.running = false;
        match scan {
            ReportScan::DeadlineEmpty => {
                value.last_result = "error".to_owned();
                value.last_error =
                    Some("recognition scan truncated before producing items".to_owned());
                if !manual {
                    value.last_window_start = window_start_ms(window);
                    let attempts = self.attempts.fetch_add(1, Ordering::Relaxed) + 1;
                    if attempts > MAX_RETRIES {
                        value.pending_report_id = None;
                        value.last_window_end = window_end_ms(window);
                        self.attempts.store(0, Ordering::Relaxed);
                        self.retry_after_ms.store(0, Ordering::Relaxed);
                    } else {
                        self.retry_after_ms.store(
                            now_ms.saturating_add(backoff_delay(attempts).as_millis() as u64),
                            Ordering::Relaxed,
                        );
                    }
                }
            }
            ReportScan::Empty => {
                value.last_result = "empty".to_owned();
                value.last_error = None;
                if !manual {
                    value.last_window_start = window_start_ms(window);
                    value.last_window_end = window_end_ms(window);
                    value.pending_report_id = None;
                    self.attempts.store(0, Ordering::Relaxed);
                    self.retry_after_ms.store(0, Ordering::Relaxed);
                }
            }
            ReportScan::Items => {}
        }
    }

    async fn maybe_run_automatic(&self, state: &CollectorState) {
        let now_ms = crate::http_ingest::unix_time_ms();
        let mut value = match load_state(state) {
            Ok(value) => value,
            Err(_) => return,
        };
        if !value.enabled || value.running {
            return;
        }
        let retry_at = self.retry_after_ms.load(Ordering::Relaxed);
        if retry_at > now_ms {
            return;
        }
        let window = if value.pending_report_id.is_some()
            && value.pending_window_end > value.pending_window_start
        {
            TimeWindow {
                from_ms: to_i64(value.pending_window_start),
                to_ms: to_i64(value.pending_window_end),
            }
        } else {
            auto_window(now_ms)
        };
        let window_end = window_end_ms(window);
        if ensure_report_offset(&mut value) {
            let _ = save_state(state, &value, now_ms);
        }
        let due = next_run_at(now_ms, value.report_offset_secs);
        if now_ms < due || value.last_window_end >= window_end {
            return;
        }
        if self.active.swap(true, Ordering::SeqCst) {
            return;
        }
        let report_id = match value.pending_report_id.clone() {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                value.pending_report_id = Some(id.clone());
                value.pending_window_start = window_start_ms(window);
                value.pending_window_end = window_end;
                if save_state(state, &value, now_ms).is_err() {
                    self.active.store(false, Ordering::SeqCst);
                    return;
                }
                id
            }
        };
        self.run_cycle(state, false, report_id, window).await;
    }
}

async fn collect_aggregate(
    state: &CollectorState,
    window: TimeWindow,
) -> Result<RecognitionAggregate, String> {
    let storage_has_clickhouse = {
        let query = state.query();
        query.storage.clickhouse_storage().is_some()
    };
    if storage_has_clickhouse {
        let state = state.clone();
        return tokio::task::spawn_blocking(move || {
            let query = state.query();
            snapshot::clickhouse_aggregate(&query.storage, window)
        })
        .await
        .map_err(|error| error.to_string())?;
    }
    let traffic = state
        .traffic_queries
        .clone()
        .ok_or_else(|| "traffic store unavailable".to_owned())?;
    tokio::task::spawn_blocking(move || {
        let queries: std::sync::MutexGuard<'_, StoreQueries> = traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queries.recognition_aggregate(window)
    })
    .await
    .map_err(|error| error.to_string())?
}

/// Assign the per-installation report offset before the due check so the first
/// automatic run uses the same schedule as later runs. Zero means unassigned.
fn ensure_report_offset(value: &mut RecognitionReportingState) -> bool {
    if value.report_offset_secs != 0 {
        return false;
    }
    value.report_offset_secs = random_offset_secs();
    true
}

fn random_offset_secs() -> u64 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])) % 21_599 + 1
}

fn window_start_ms(window: TimeWindow) -> u64 {
    u64::try_from(window.from_ms.max(0)).unwrap_or(0)
}

fn window_end_ms(window: TimeWindow) -> u64 {
    u64::try_from(window.to_ms.max(0)).unwrap_or(0)
}

/// Return the domains and applications that the payload actually uploads.
/// Only this subset may enter the seven-day automatic deduplication.
fn uploaded_items(
    aggregate: &RecognitionAggregate,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
    (
        snapshot::top_n(&aggregate.domains, MAX_REPORTED_ITEMS)
            .into_iter()
            .collect(),
        snapshot::top_n(&aggregate.ndpi, MAX_REPORTED_ITEMS)
            .into_iter()
            .collect(),
    )
}

pub(crate) fn install(state: &CollectorState) -> Result<Arc<ReportingCoordinator>, String> {
    let mut installed = state
        .reporting
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(coordinator) = installed.as_ref() {
        return Ok(Arc::clone(coordinator));
    }
    let mut value = load_state(state)?;
    if value.running {
        value.running = false;
        save_state(state, &value, crate::http_ingest::unix_time_ms())?;
    }
    let coordinator = Arc::new(ReportingCoordinator::new());
    *installed = Some(Arc::clone(&coordinator));
    Ok(coordinator)
}

pub(crate) fn spawn(state: CollectorState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            match install(&state) {
                Ok(coordinator) => coordinator.maybe_run_automatic(&state).await,
                Err(error) => tracing::error!(%error, "reporting coordinator recovery failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600_000;

    #[test]
    fn installation_recovers_only_the_abandoned_run() {
        let state = CollectorState::new("report-test");
        let running = RecognitionReportingState {
            running: true,
            ..Default::default()
        };
        save_state(&state, &running, 1).unwrap();
        let coordinator = install(&state).unwrap();
        assert!(!load_state(&state).unwrap().running);
        save_state(&state, &running, 2).unwrap();
        assert!(Arc::ptr_eq(&coordinator, &install(&state.clone()).unwrap()));
        assert!(load_state(&state).unwrap().running);
    }

    #[test]
    fn computes_last_complete_utc_day() {
        let now = 2 * 24 * HOUR + 5 * HOUR;
        let (start, end) = last_complete_utc_day(now);
        assert_eq!(end, 2 * 24 * HOUR);
        assert_eq!(start, 24 * HOUR);
    }

    #[test]
    fn auto_window_covers_previous_day() {
        let now = 100 * HOUR;
        let window = auto_window(now);
        assert_eq!(window.from_ms, 72 * HOUR as i64);
        assert_eq!(window.to_ms, 96 * HOUR as i64);
    }

    #[test]
    fn manual_window_covers_last_24h() {
        let now = 100 * HOUR;
        let window = manual_window(now);
        assert_eq!(window.to_ms - window.from_ms, 24 * HOUR as i64);
    }

    #[test]
    fn next_run_respects_offset() {
        let now = 2 * 24 * HOUR + HOUR;
        assert_eq!(next_run_at(now, 0), 2 * 24 * HOUR);
        assert_eq!(next_run_at(now, 3600), 2 * 24 * HOUR + HOUR);
    }

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_delay(1), Duration::from_secs(900));
        assert_eq!(backoff_delay(2), Duration::from_secs(3600));
        assert_eq!(backoff_delay(3), Duration::from_secs(4 * 3600));
    }

    #[test]
    fn deadline_empty_scan_retries_for_automatic_runs() {
        let coordinator = ReportingCoordinator::new();
        let window = TimeWindow {
            from_ms: 0,
            to_ms: (24 * HOUR) as i64,
        };
        let mut auto_state = RecognitionReportingState {
            running: true,
            pending_report_id: Some("auto-1".to_owned()),
            ..Default::default()
        };
        for attempt in 1..=MAX_RETRIES {
            coordinator.finish_non_item_scan(
                ReportScan::DeadlineEmpty,
                false,
                window,
                100 * HOUR,
                &mut auto_state,
            );
            assert!(!auto_state.running);
            assert_eq!(auto_state.last_result, "error");
            assert_eq!(auto_state.pending_report_id.as_deref(), Some("auto-1"));
            assert_eq!(coordinator.attempts.load(Ordering::Relaxed), attempt);
            assert!(coordinator.retry_after_ms.load(Ordering::Relaxed) > 100 * HOUR);
        }
        coordinator.finish_non_item_scan(
            ReportScan::DeadlineEmpty,
            false,
            window,
            100 * HOUR,
            &mut auto_state,
        );
        assert!(auto_state.pending_report_id.is_none());
        assert_eq!(auto_state.last_window_end, 24 * HOUR);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 0);
    }

    fn automatic_pending_state() -> RecognitionReportingState {
        RecognitionReportingState {
            pending_report_id: Some("auto-1".to_owned()),
            pending_window_start: 1,
            pending_window_end: 2,
            last_window_start: 3,
            last_window_end: 4,
            ..Default::default()
        }
    }

    #[test]
    fn manual_non_item_scans_leave_automatic_state_untouched() {
        let coordinator = ReportingCoordinator::new();
        coordinator.attempts.store(2, Ordering::Relaxed);
        coordinator.retry_after_ms.store(9_999, Ordering::Relaxed);
        let window = TimeWindow {
            from_ms: 0,
            to_ms: (24 * HOUR) as i64,
        };
        let mut state = automatic_pending_state();
        state.running = true;

        coordinator.finish_non_item_scan(ReportScan::Empty, true, window, 100 * HOUR, &mut state);
        assert!(!state.running);
        assert_eq!(state.last_result, "empty");
        assert_eq!(state.last_error, None);
        assert_eq!(state.pending_report_id.as_deref(), Some("auto-1"));
        assert_eq!(state.pending_window_start, 1);
        assert_eq!(state.pending_window_end, 2);
        assert_eq!(state.last_window_start, 3);
        assert_eq!(state.last_window_end, 4);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 2);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 9_999);

        state.running = true;
        coordinator.finish_non_item_scan(
            ReportScan::DeadlineEmpty,
            true,
            window,
            100 * HOUR,
            &mut state,
        );
        assert!(!state.running);
        assert_eq!(state.last_result, "error");
        assert_eq!(state.pending_report_id.as_deref(), Some("auto-1"));
        assert_eq!(state.last_window_end, 4);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 2);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 9_999);
    }

    #[test]
    fn manual_success_does_not_advance_the_automatic_checkpoint() {
        let coordinator = ReportingCoordinator::new();
        coordinator.attempts.store(2, Ordering::Relaxed);
        coordinator.retry_after_ms.store(9_999, Ordering::Relaxed);
        let window = manual_window(100 * HOUR);
        let mut state = automatic_pending_state();

        coordinator.apply_send_outcome(&mut state, true, window, 12_345, SendOutcome::Accepted);
        assert_eq!(state.last_result, "sent");
        assert_eq!(state.last_success_at, 12_345);
        assert_eq!(state.last_error, None);
        assert_eq!(state.pending_report_id.as_deref(), Some("auto-1"));
        assert_eq!(state.pending_window_start, 1);
        assert_eq!(state.pending_window_end, 2);
        assert_eq!(state.last_window_start, 3);
        assert_eq!(state.last_window_end, 4);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 2);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 9_999);
    }

    #[test]
    fn automatic_success_advances_the_checkpoint_and_clears_backoff() {
        let coordinator = ReportingCoordinator::new();
        coordinator.attempts.store(2, Ordering::Relaxed);
        coordinator.retry_after_ms.store(9_999, Ordering::Relaxed);
        let window = TimeWindow {
            from_ms: 0,
            to_ms: (24 * HOUR) as i64,
        };
        let mut state = automatic_pending_state();

        coordinator.apply_send_outcome(&mut state, false, window, 12_345, SendOutcome::Duplicate);
        assert_eq!(state.last_result, "sent");
        assert_eq!(state.pending_report_id, None);
        assert_eq!(state.last_window_start, 0);
        assert_eq!(state.last_window_end, 24 * HOUR);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn manual_failures_do_not_touch_automatic_backoff() {
        let coordinator = ReportingCoordinator::new();
        let window = manual_window(100 * HOUR);
        for outcome in [
            SendOutcome::Retryable("timeout".to_owned()),
            SendOutcome::RateLimited,
            SendOutcome::Rejected("bad".to_owned()),
        ] {
            coordinator.attempts.store(2, Ordering::Relaxed);
            coordinator.retry_after_ms.store(9_999, Ordering::Relaxed);
            let mut state = automatic_pending_state();
            coordinator.apply_send_outcome(&mut state, true, window, 12_345, outcome);
            assert_eq!(state.last_result, "error");
            assert_eq!(state.pending_report_id.as_deref(), Some("auto-1"));
            assert_eq!(state.last_window_end, 4);
            assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 2);
            assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 9_999);
        }
    }

    #[test]
    fn ensure_report_offset_assigns_once_across_the_day() {
        let mut state = RecognitionReportingState::default();
        assert!(ensure_report_offset(&mut state));
        let offset = state.report_offset_secs;
        assert!((1..21_600).contains(&offset));
        assert!(!ensure_report_offset(&mut state));
        assert_eq!(state.report_offset_secs, offset);
    }

    fn aggregate(truncated: bool, deadline_hit: bool) -> RecognitionAggregate {
        RecognitionAggregate {
            truncated,
            deadline_hit,
            ..Default::default()
        }
    }

    #[test]
    fn scan_classification_retries_only_a_deadline_hit() {
        assert!(matches!(
            ReportScan::from_aggregate(&aggregate(false, false)),
            ReportScan::Empty
        ));
        assert!(matches!(
            ReportScan::from_aggregate(&aggregate(true, false)),
            ReportScan::Empty
        ));
        assert!(matches!(
            ReportScan::from_aggregate(&aggregate(true, true)),
            ReportScan::DeadlineEmpty
        ));
        assert!(matches!(
            ReportScan::from_aggregate(&aggregate(false, true)),
            ReportScan::DeadlineEmpty
        ));
        let mut items = aggregate(true, true);
        items.domains.insert("example.com".to_owned(), 1);
        assert!(matches!(
            ReportScan::from_aggregate(&items),
            ReportScan::Items
        ));
    }

    #[test]
    fn only_uploaded_top_items_are_recorded_as_reported() {
        let mut aggregate = RecognitionAggregate::default();
        for index in 0..25_u64 {
            aggregate
                .domains
                .insert(format!("d{index:02}.example.com"), index + 1);
            aggregate.ndpi.insert(format!("app-{index:02}"), index + 1);
        }
        let (domains, ndpi) = uploaded_items(&aggregate);
        assert_eq!(domains.len(), MAX_REPORTED_ITEMS);
        assert_eq!(ndpi.len(), MAX_REPORTED_ITEMS);
        assert!(domains.contains_key("d24.example.com"));
        assert!(domains.contains_key("d05.example.com"));
        assert!(!domains.contains_key("d04.example.com"));
        assert!(ndpi.contains_key("app-24"));
        assert!(!ndpi.contains_key("app-00"));
    }

    #[test]
    fn coverage_empty_finishes_without_retry_or_pending_report() {
        let coordinator = ReportingCoordinator::new();
        coordinator.attempts.store(2, Ordering::Relaxed);
        coordinator
            .retry_after_ms
            .store(u64::MAX, Ordering::Relaxed);
        let window = TimeWindow {
            from_ms: 0,
            to_ms: (24 * HOUR) as i64,
        };
        let mut state = RecognitionReportingState {
            running: true,
            pending_report_id: Some("auto-1".to_owned()),
            ..Default::default()
        };
        coordinator.finish_non_item_scan(ReportScan::Empty, false, window, 100 * HOUR, &mut state);
        assert!(!state.running);
        assert_eq!(state.last_result, "empty");
        assert_eq!(state.last_error, None);
        assert!(state.pending_report_id.is_none());
        assert_eq!(state.last_window_end, 24 * HOUR);
        assert_eq!(coordinator.attempts.load(Ordering::Relaxed), 0);
        assert_eq!(coordinator.retry_after_ms.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn random_offset_stays_in_first_six_hours() {
        for _ in 0..64 {
            assert!((1..21_600).contains(&random_offset_secs()));
        }
    }
}
