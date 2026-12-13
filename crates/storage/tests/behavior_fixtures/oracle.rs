//! Independent oracle for the traffic behavior fixtures.
//!
//! The oracle re-derives the per-minute ledger, the group feature summaries and
//! the per-rule ground truth directly from raw synthetic slices. It shares no
//! code with the storage reader or the rule evaluator, so a later replay task
//! can compare both against these values with zero tolerance.
#![allow(
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::too_many_lines
)]
#![allow(dead_code)] // Consumed by replay tasks that land after this fixture set.

use std::collections::{BTreeMap, BTreeSet};

use netqmon_storage::behavior::{
    BehaviorBasis, BehaviorCompleteness, BehaviorCoverage, BehaviorDetailLoss,
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorJsonlRecord, BehaviorReasonCode,
    BehaviorRuleHit, BehaviorRuleId, BehaviorScope, BehaviorWindow, CanonicalIp, DeviceGroupKey,
    FeatureInput, PortGroupKey,
};

use super::{
    ACTIVE_MINUTE_BYTES, CoverageSpec, LedgerBytes, LedgerKey, MULTI_PEER_MAX_TOP10_SHARE_PCT,
    MULTI_PEER_MIN_ACTIVE_UPLOAD_MINUTES, MULTI_PEER_MIN_DISTINCT_REMOTE_IPS,
    MULTI_PEER_MIN_UPLOAD_BYTES, MULTI_PEER_MIN_UPLOAD_SHARE_PCT, RULE_VERSION,
    SUSTAINED_MIN_ACTIVE_MINUTES, SUSTAINED_MIN_DIRECTION_BYTES, SUSTAINED_MIN_DIRECTION_SHARE_PCT,
    WINDOW_10M_MS,
};

/// Reconciles both byte columns per window, gateway, device, event minute and
/// scope. Every accounted slice is charged to exactly one cell per window.
pub fn reconcile_ledger(
    inputs: &[FeatureInput],
    window: BehaviorWindow,
) -> BTreeMap<LedgerKey, LedgerBytes> {
    let mut ledger: BTreeMap<LedgerKey, LedgerBytes> = BTreeMap::new();
    for input in inputs {
        if !window.contains_minute(input.window_minute_ms) {
            continue;
        }
        ledger
            .entry(LedgerKey {
                window,
                gateway_id: input.gateway_id,
                device_id: input.device_id,
                minute_ms: input.window_minute_ms,
                scope: input.scope,
            })
            .or_default()
            .add(input.upload_bytes, input.download_bytes);
    }
    ledger
}

/// Every observable group in the window: one device group and one port group
/// per distinct `(gateway, device, scope, canonical client ip, protocol,
/// client port)`. Zero-byte slices carry no accounted traffic and add none.
pub fn group_keys(inputs: &[FeatureInput], window: BehaviorWindow) -> BTreeSet<BehaviorGroupKey> {
    let mut groups = BTreeSet::new();
    for input in inputs {
        if !window.contains_minute(input.window_minute_ms) || accounted_bytes(input) == 0 {
            continue;
        }
        groups.insert(device_group(input));
        groups.insert(port_group(input));
    }
    groups
}

/// Reduces one labeled group from the raw slices.
pub fn feature_summary(
    inputs: &[FeatureInput],
    window: BehaviorWindow,
    group: &BehaviorGroupKey,
) -> BehaviorFeatureSummary {
    let mut summary = BehaviorFeatureSummary::default();
    let mut upload_by_minute: BTreeMap<i64, u64> = BTreeMap::new();
    let mut download_by_minute: BTreeMap<i64, u64> = BTreeMap::new();
    let mut peers: BTreeMap<CanonicalIp, (u64, u64)> = BTreeMap::new();
    let mut remote_ports = BTreeSet::new();
    let mut sessions = BTreeSet::new();
    for input in inputs {
        if !window.contains_minute(input.window_minute_ms) || !belongs(group, input) {
            continue;
        }
        if accounted_bytes(input) == 0 {
            continue;
        }
        summary.upload_bytes += input.upload_bytes;
        summary.download_bytes += input.download_bytes;
        *upload_by_minute.entry(input.window_minute_ms).or_default() += input.upload_bytes;
        *download_by_minute
            .entry(input.window_minute_ms)
            .or_default() += input.download_bytes;
        let peer = peers.entry(input.remote_ip).or_default();
        peer.0 += input.upload_bytes;
        peer.1 += input.download_bytes;
        remote_ports.insert(input.remote_port);
        sessions.insert(input.session_id.clone());
        if input.is_unknown {
            summary.unknown_bytes += input.upload_bytes + input.download_bytes;
        }
    }
    summary.active_upload_minutes = active_minute_count(&upload_by_minute);
    summary.active_download_minutes = active_minute_count(&download_by_minute);
    summary.distinct_remote_ips = u64::try_from(peers.len()).expect("peer count fits");
    summary.distinct_remote_ports =
        u64::try_from(remote_ports.len()).expect("remote port count fits");
    summary.unique_sessions = u64::try_from(sessions.len()).expect("session count fits");
    summary.bidirectional_peers = u64::try_from(
        peers
            .values()
            .filter(|(upload, download)| *upload > 0 && *download > 0)
            .count(),
    )
    .expect("peer count fits");
    summary.top10_peer_upload_bytes = top10_upload(&peers);
    summary
}

/// Rule ids evaluated for a complete Internet ten-minute group. A device group
/// only carries the sustained rules; a port group only the multi-peer rule.
pub fn applicable_rules(
    window: BehaviorWindow,
    group: &BehaviorGroupKey,
) -> BTreeSet<BehaviorRuleId> {
    let mut rules = BTreeSet::new();
    if window.duration_ms() != WINDOW_10M_MS || scope_of(group) != BehaviorScope::Internet {
        return rules;
    }
    match group {
        BehaviorGroupKey::Device(_) => {
            rules.insert(BehaviorRuleId::SustainedUpload);
            rules.insert(BehaviorRuleId::SustainedDownload);
        }
        BehaviorGroupKey::Port(_) => {
            rules.insert(BehaviorRuleId::MultiPeerUpload);
        }
    }
    rules
}

/// Versioned per-rule verdict for one group. Every rule gets an explicit entry;
/// an ineligible rule is an explicit miss rather than a silent omission.
pub fn rule_verdicts(
    window: BehaviorWindow,
    group: &BehaviorGroupKey,
    features: &BehaviorFeatureSummary,
) -> BTreeMap<BehaviorRuleId, BehaviorRuleHit> {
    let applicable = applicable_rules(window, group);
    let multi = applicable.contains(&BehaviorRuleId::MultiPeerUpload);
    let upload = applicable.contains(&BehaviorRuleId::SustainedUpload);
    let download = applicable.contains(&BehaviorRuleId::SustainedDownload);
    let hits = [
        (
            BehaviorRuleId::MultiPeerUpload,
            multi && multi_peer_hit(features),
        ),
        (
            BehaviorRuleId::SustainedUpload,
            upload
                && sustained_hit(
                    features.upload_bytes,
                    features.download_bytes,
                    features.active_upload_minutes,
                ),
        ),
        (
            BehaviorRuleId::SustainedDownload,
            download
                && sustained_hit(
                    features.download_bytes,
                    features.upload_bytes,
                    features.active_download_minutes,
                ),
        ),
    ];
    hits.into_iter()
        .map(|(rule, hit)| {
            (
                rule,
                BehaviorRuleHit {
                    rule_version: RULE_VERSION.to_owned(),
                    hit,
                },
            )
        })
        .collect()
}

/// Complete coverage for an unclipped, lossless synthetic cut.
pub fn complete_coverage(window: BehaviorWindow) -> BehaviorCoverage {
    BehaviorCoverage {
        basis: BehaviorBasis::ContributionMinute,
        requested_from_ms: window.from_ms(),
        requested_to_ms: window.to_ms(),
        effective_from_ms: window.from_ms(),
        effective_to_ms: window.to_ms(),
        retained_from_ms: None,
        retention_clipped: false,
        history_unconfirmed: false,
        scan_partial: false,
        detail_loss: BehaviorDetailLoss::default(),
        completeness: BehaviorCompleteness::Complete,
        reason_codes: BTreeSet::new(),
    }
}

/// Derives the expected coverage object from declared synthetic cut metadata:
/// retention clipping, dropped contributions and overlapping detail loss each
/// force `partial` with their specific reason code.
pub fn expected_coverage(effective: BehaviorWindow, spec: &CoverageSpec) -> BehaviorCoverage {
    let retention_clipped = effective.from_ms() > spec.requested.from_ms();
    let mut reason_codes = BTreeSet::new();
    if retention_clipped {
        reason_codes.insert(BehaviorReasonCode::RetentionClipped);
    }
    if spec.dropped_contributions > 0 {
        reason_codes.insert(BehaviorReasonCode::DroppedContributions);
    }
    if spec.detail_loss.overlaps_window {
        reason_codes.insert(BehaviorReasonCode::DetailLossOverlap);
    }
    let completeness = if reason_codes.is_empty() {
        BehaviorCompleteness::Complete
    } else {
        BehaviorCompleteness::Partial
    };
    BehaviorCoverage {
        basis: BehaviorBasis::ContributionMinute,
        requested_from_ms: spec.requested.from_ms(),
        requested_to_ms: spec.requested.to_ms(),
        effective_from_ms: effective.from_ms(),
        effective_to_ms: effective.to_ms(),
        retained_from_ms: spec.retained_from_ms,
        retention_clipped,
        history_unconfirmed: false,
        scan_partial: completeness == BehaviorCompleteness::Partial,
        detail_loss: spec.detail_loss,
        completeness,
        reason_codes,
    }
}

/// One JSONL record per observable group, sorted by `(window, group)`.
pub fn records_for_window(
    window: BehaviorWindow,
    inputs: &[FeatureInput],
    coverage: &BehaviorCoverage,
) -> Vec<BehaviorJsonlRecord> {
    group_keys(inputs, window)
        .into_iter()
        .map(|group| {
            let features = feature_summary(inputs, window, &group);
            let rules = rule_verdicts(window, &group, &features);
            BehaviorJsonlRecord {
                window,
                group,
                coverage: coverage.clone(),
                features,
                rules,
            }
        })
        .collect()
}

/// Records for several windows, using declared coverage when supplied.
pub fn expected_records(
    windows: &[BehaviorWindow],
    inputs: &[FeatureInput],
    coverage: Option<&CoverageSpec>,
) -> Vec<BehaviorJsonlRecord> {
    let mut records = Vec::new();
    for window in windows {
        let window_coverage = coverage.map_or_else(
            || complete_coverage(*window),
            |spec| expected_coverage(*window, spec),
        );
        records.extend(records_for_window(*window, inputs, &window_coverage));
    }
    records
}

fn accounted_bytes(input: &FeatureInput) -> u64 {
    input.upload_bytes + input.download_bytes
}

fn device_group(input: &FeatureInput) -> BehaviorGroupKey {
    BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: input.gateway_id,
        device_id: input.device_id,
        scope: input.scope,
    })
}

fn port_group(input: &FeatureInput) -> BehaviorGroupKey {
    BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: input.gateway_id,
        device_id: input.device_id,
        client_ip: input.client_ip,
        protocol: input.protocol,
        client_port: input.client_port,
        scope: input.scope,
    })
}

fn belongs(group: &BehaviorGroupKey, input: &FeatureInput) -> bool {
    match group {
        BehaviorGroupKey::Device(key) => {
            input.gateway_id == key.gateway_id
                && input.device_id == key.device_id
                && input.scope == key.scope
        }
        BehaviorGroupKey::Port(key) => {
            input.gateway_id == key.gateway_id
                && input.device_id == key.device_id
                && input.scope == key.scope
                && input.client_ip == key.client_ip
                && input.protocol == key.protocol
                && input.client_port == key.client_port
        }
    }
}

fn scope_of(group: &BehaviorGroupKey) -> BehaviorScope {
    match group {
        BehaviorGroupKey::Device(key) => key.scope,
        BehaviorGroupKey::Port(key) => key.scope,
    }
}

fn active_minute_count(by_minute: &BTreeMap<i64, u64>) -> u64 {
    u64::try_from(
        by_minute
            .values()
            .filter(|bytes| **bytes >= ACTIVE_MINUTE_BYTES)
            .count(),
    )
    .expect("minute count fits")
}

fn top10_upload(peers: &BTreeMap<CanonicalIp, (u64, u64)>) -> u64 {
    let mut ranked: Vec<(CanonicalIp, u64)> = peers
        .iter()
        .map(|(ip, (upload, _))| (*ip, *upload))
        .collect();
    // Upload descending, canonical IP ascending. `CanonicalIp` orders IPv4
    // before IPv6 and compares octets numerically.
    ranked.sort_unstable_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    ranked.iter().take(10).map(|(_, upload)| *upload).sum()
}

fn multi_peer_hit(features: &BehaviorFeatureSummary) -> bool {
    let total = u128::from(features.upload_bytes) + u128::from(features.download_bytes);
    features.distinct_remote_ips >= MULTI_PEER_MIN_DISTINCT_REMOTE_IPS
        && features.upload_bytes >= MULTI_PEER_MIN_UPLOAD_BYTES
        && ratio_at_least(
            features.upload_bytes,
            total,
            MULTI_PEER_MIN_UPLOAD_SHARE_PCT,
        )
        && features.upload_bytes > 0
        && ratio_at_most(
            features.top10_peer_upload_bytes,
            u128::from(features.upload_bytes),
            MULTI_PEER_MAX_TOP10_SHARE_PCT,
        )
        && features.active_upload_minutes >= MULTI_PEER_MIN_ACTIVE_UPLOAD_MINUTES
}

fn sustained_hit(direction_bytes: u64, other_bytes: u64, active_minutes: u64) -> bool {
    let total = u128::from(direction_bytes) + u128::from(other_bytes);
    direction_bytes >= SUSTAINED_MIN_DIRECTION_BYTES
        && active_minutes >= SUSTAINED_MIN_ACTIVE_MINUTES
        && ratio_at_least(direction_bytes, total, SUSTAINED_MIN_DIRECTION_SHARE_PCT)
}

fn ratio_at_least(numerator: u64, denominator: u128, percent: u128) -> bool {
    denominator > 0 && u128::from(numerator) * 100 >= denominator * percent
}

fn ratio_at_most(numerator: u64, denominator: u128, percent: u128) -> bool {
    denominator > 0 && u128::from(numerator) * 100 <= denominator * percent
}
