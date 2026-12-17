use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub(crate) const DEDUP_TTL_MS: u64 = 7 * 24 * 3600 * 1000;

#[derive(Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct RecognitionReportingState {
    pub enabled: bool,
    pub last_attempt_at: u64,
    pub last_success_at: u64,
    pub last_result: String,
    pub last_error: Option<String>,
    /// Start of the last completed automatic window. Manual runs do not change it.
    pub last_window_start: u64,
    /// Exclusive end of the last completed automatic window. Manual runs do not
    /// change it, so they cannot suppress the day's automatic report.
    pub last_window_end: u64,
    /// In-flight automatic report. Manual runs use their own id and window.
    pub pending_report_id: Option<String>,
    pub pending_window_start: u64,
    pub pending_window_end: u64,
    pub report_offset_secs: u64,
    pub last_manual_at: u64,
    pub running: bool,
    pub reported_domains: BTreeMap<String, u64>,
    pub reported_ndpi: BTreeMap<String, u64>,
}

impl RecognitionReportingState {
    pub(crate) fn prune(&mut self, now_ms: u64) {
        self.reported_domains
            .retain(|_, time| now_ms.saturating_sub(*time) <= DEDUP_TTL_MS);
        self.reported_ndpi
            .retain(|_, time| now_ms.saturating_sub(*time) <= DEDUP_TTL_MS);
    }

    pub(crate) fn filter_automatic(
        &self,
        domains: &mut BTreeMap<String, u64>,
        ndpi: &mut BTreeMap<String, u64>,
        now_ms: u64,
    ) {
        domains.retain(|key, _| !self.is_recent(self.reported_domains.get(key), now_ms));
        ndpi.retain(|key, _| !self.is_recent(self.reported_ndpi.get(key), now_ms));
    }

    fn is_recent(&self, timestamp: Option<&u64>, now_ms: u64) -> bool {
        timestamp.is_some_and(|time| now_ms.saturating_sub(*time) <= DEDUP_TTL_MS)
    }

    pub(crate) fn record_reported(
        &mut self,
        domains: &BTreeMap<String, u64>,
        ndpi: &BTreeMap<String, u64>,
        now_ms: u64,
    ) {
        self.reported_domains
            .extend(domains.keys().map(|key| (key.clone(), now_ms)));
        self.reported_ndpi
            .extend(ndpi.keys().map(|key| (key.clone(), now_ms)));
        self.prune(now_ms);
    }
}

impl Default for RecognitionReportingState {
    fn default() -> Self {
        Self {
            enabled: false,
            last_attempt_at: 0,
            last_success_at: 0,
            last_result: "never".to_owned(),
            last_error: None,
            last_window_start: 0,
            last_window_end: 0,
            pending_report_id: None,
            pending_window_start: 0,
            pending_window_end: 0,
            report_offset_secs: 0,
            last_manual_at: 0,
            running: false,
            reported_domains: BTreeMap::new(),
            reported_ndpi: BTreeMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEDUP_TTL_MS, RecognitionReportingState};
    use std::collections::BTreeMap;

    #[test]
    fn filters_recent_and_keeps_expired_entries_available() {
        let mut state = RecognitionReportingState::default();
        state.reported_domains.insert("recent.test".into(), 10);
        state.reported_ndpi.insert("old-app".into(), 0);
        let mut domains = BTreeMap::from([("recent.test".into(), 1), ("other.test".into(), 2)]);
        let mut ndpi = BTreeMap::from([("old-app".into(), 3)]);
        state.filter_automatic(&mut domains, &mut ndpi, 10 + DEDUP_TTL_MS);
        assert_eq!(domains, BTreeMap::from([("other.test".into(), 2)]));
        assert_eq!(ndpi.len(), 1);
    }

    #[test]
    fn manual_path_skips_automatic_filter() {
        let mut state = RecognitionReportingState::default();
        state.reported_domains.insert("seen.test".into(), 100);
        let domains = BTreeMap::from([("seen.test".into(), 1)]);
        assert_eq!(domains.len(), 1);
        state.record_reported(&domains, &BTreeMap::new(), 101);
        assert_eq!(state.reported_domains["seen.test"], 101);
    }

    #[test]
    fn prune_removes_expired_history() {
        let mut state = RecognitionReportingState::default();
        state.reported_domains.insert("expired.test".into(), 1);
        state.reported_ndpi.insert("valid".into(), 2);
        state.prune(DEDUP_TTL_MS + 2);
        assert!(!state.reported_domains.contains_key("expired.test"));
        assert!(state.reported_ndpi.contains_key("valid"));
    }

    #[test]
    fn old_json_defaults_missing_fields() {
        let state: RecognitionReportingState = serde_json::from_str("{}").unwrap();
        assert_eq!(state.last_result, "never");
        assert!(!state.enabled);
    }
}
