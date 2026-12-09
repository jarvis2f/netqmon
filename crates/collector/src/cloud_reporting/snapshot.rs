use std::collections::BTreeMap;

use std::time::Duration;

use netqmon_storage::Storage;
use netqmon_storage::engine::DictionaryKind;
use netqmon_storage::query::{QueryEngine, QueryLimits, TimeWindow};

use super::etld::normalize_domain;
use crate::query_api::store::StoreQueries;

pub(crate) const MAX_AGGREGATE_KEYS: usize = 100_000;

/// Number of domains and applications included in one upload. The same subset
/// is recorded for the seven-day automatic deduplication so an item that was
/// never sent is not suppressed.
pub(crate) const MAX_REPORTED_ITEMS: usize = 20;

const DEFAULT_REPORTING_SCAN_TIMEOUT: Duration = Duration::from_secs(2);

fn reporting_scan_timeout() -> Duration {
    std::env::var("NETQMON_RECOGNITION_SCAN_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|ms| *ms >= 200)
        .map_or(DEFAULT_REPORTING_SCAN_TIMEOUT, Duration::from_millis)
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RecognitionAggregate {
    pub total_flows: u64,
    pub unmatched_flows: u64,
    pub domains: BTreeMap<String, u64>,
    pub ndpi: BTreeMap<String, u64>,
    pub coverage_from: u64,
    /// Whether visible coverage is incomplete for any reason. This is the
    /// payload `coverage.truncated` bit.
    pub truncated: bool,
    /// Whether the last scan stopped at its budget deadline rather than at a
    /// retention boundary. Only this case benefits from a retry.
    pub deadline_hit: bool,
}

pub(crate) fn local_aggregate(
    queries: &StoreQueries,
    window: TimeWindow,
) -> Result<RecognitionAggregate, String> {
    let limits = QueryLimits {
        timeout: reporting_scan_timeout(),
        ..QueryLimits::from_env()
    };
    let budget = QueryEngine::new(limits)
        .map_err(|error| error.to_string())?
        .session_scan_budget();
    let summary = queries
        .backend
        .recognition_session_summary_with_budget(window, &budget)
        .map_err(|e| e.to_string())?;
    let mut aggregate = RecognitionAggregate {
        coverage_from: summary.coverage_from,
        truncated: summary.recognition_truncated,
        deadline_hit: summary.deadline_hit,
        ..Default::default()
    };
    for group in summary.groups {
        aggregate.total_flows += group.count;
        let recognized = group.application_id.0 != 0
            && queries
                .backend
                .resolve(DictionaryKind::Application, group.application_id.0)
                .is_some_and(|name| !name.is_empty() && !name.eq_ignore_ascii_case("unknown"));
        if !recognized {
            aggregate.unmatched_flows += group.count;
            if group.domain_id.0 != 0 {
                if let Some(domain) = queries
                    .backend
                    .resolve(DictionaryKind::Domain, group.domain_id.0)
                    .and_then(normalize_domain)
                    .filter(|domain| is_reportable_domain(domain))
                {
                    add_bounded(
                        &mut aggregate.domains,
                        &domain,
                        group.count,
                        &mut aggregate.truncated,
                    );
                }
            }
        }
        for name in group.unmatched_ndpi.iter().map(String::as_str) {
            if let Some(name) = normalize_ndpi_name(name) {
                add_bounded(
                    &mut aggregate.ndpi,
                    &name,
                    group.count,
                    &mut aggregate.truncated,
                );
            }
        }
    }
    Ok(aggregate)
}

fn add_bounded(map: &mut BTreeMap<String, u64>, key: &str, count: u64, truncated: &mut bool) {
    if let Some(value) = map.get_mut(key) {
        *value = value.saturating_add(count);
        return;
    }
    if map.len() >= MAX_AGGREGATE_KEYS {
        *truncated = true;
        return;
    }
    map.insert(key.to_owned(), count);
}

/// Mirrors the Cloud validator so a single malformed hostname cannot make the
/// Cloud reject an entire daily report.
#[must_use]
pub(crate) fn is_reportable_domain(domain: &str) -> bool {
    if domain.len() < 3 || domain.len() > 253 || domain.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
    })
}

fn normalize_ndpi_name(name: &str) -> Option<String> {
    let name = name.trim();
    if name.is_empty() || name.eq_ignore_ascii_case("unknown") || name.len() > 128 {
        return None;
    }
    Some(name.to_owned())
}

pub(crate) fn clickhouse_aggregate(
    storage: &Storage,
    window: TimeWindow,
) -> Result<RecognitionAggregate, String> {
    crate::recognition_diagnostics::recognition_aggregate_clickhouse(storage, window)
}

pub(crate) fn top_n(map: &BTreeMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut values: Vec<_> = map.iter().map(|(k, v)| (k.clone(), *v)).collect();
    values.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    values.truncate(limit);
    values
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn top_n_sorts_and_truncates() {
        let map = BTreeMap::from([
            ("z".to_owned(), 2),
            ("a".to_owned(), 2),
            ("b".to_owned(), 5),
        ]);
        assert_eq!(top_n(&map, 2), vec![("b".into(), 5), ("a".into(), 2)]);
    }
    #[test]
    fn ndpi_names_trim_filter_and_accumulate() {
        let mut map = BTreeMap::new();
        let mut truncated = false;
        for name in [" app ", "app", "unknown", " "] {
            if let Some(name) = normalize_ndpi_name(name) {
                add_bounded(&mut map, &name, 3, &mut truncated);
            }
        }
        assert_eq!(map, BTreeMap::from([("app".into(), 6)]));
        assert!(!truncated);
    }

    #[test]
    fn domain_validation_matches_cloud_rules() {
        for valid in ["example.com", "a.b.example.co.uk", "xn--bcher-kva.example"] {
            assert!(is_reportable_domain(valid), "{valid}");
        }
        for invalid in [
            "localhost",
            "192.0.2.1",
            "_dmarc.example.com",
            "UPPER.example.com",
            "-leading.example.com",
            "trailing-.example.com",
            "a..example.com",
            "example.com.",
        ] {
            assert!(!is_reportable_domain(invalid), "{invalid}");
        }
    }

    #[test]
    fn aggregate_map_stops_at_key_cap() {
        let mut map = BTreeMap::new();
        let mut truncated = false;
        for index in 0..(MAX_AGGREGATE_KEYS + 5) {
            add_bounded(
                &mut map,
                &format!("d{index}.example.com"),
                1,
                &mut truncated,
            );
        }
        assert_eq!(map.len(), MAX_AGGREGATE_KEYS);
        assert!(truncated);
    }
    #[test]
    fn subdomains_normalize_before_aggregation() {
        let mut map = BTreeMap::new();
        for d in ["one.example.com", "two.example.com"] {
            *map.entry(normalize_domain(d).unwrap()).or_default() += 1_u64;
        }
        assert_eq!(map, BTreeMap::from([("example.com".into(), 2)]));
    }
}
