//! Pure feature extraction, candidate pre-filtering, and fixed-point behavior rules.
//!
//! All rule arithmetic uses checked `u64` accumulation and `u128` cross-multiplication
//! without floating-point operations. Incomplete coverage or budget exhaustion clears
//! emitted rule verdicts and degrades coverage to `partial` with explicit reason codes.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    BehaviorBasis, BehaviorBudget, BehaviorCompleteness, BehaviorCoverage, BehaviorDetailLoss,
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorJsonlRecord, BehaviorReasonCode,
    BehaviorRuleHit, BehaviorRuleId, BehaviorScope, BehaviorWindow, CanonicalIp, DeviceGroupKey,
    FeatureInput, PortGroupKey,
};
use crate::engine::{DeviceId, GatewayId};

/// Default rule version identifier for Phase 1 fixed-point behavior rules.
pub const DEFAULT_RULE_VERSION: &str = "tb-v1";
/// Extended rule version enabling `SustainedBidirectional` and `DeviceMultiPeerUpload`.
pub const TB_V2_RULE_VERSION: &str = "tb-v2";

/// Standard evaluation window duration in milliseconds (10 minutes).
pub const STANDARD_WINDOW_DURATION_MS: i64 = 600_000;

/// Default minimum distinct remote IPs for `MultiPeerUpload`.
pub const DEFAULT_MULTI_PEER_MIN_REMOTE_IPS: u64 = 500;
/// Default minimum upload bytes for `MultiPeerUpload` (64 MiB).
pub const DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES: u64 = 67_108_864;
/// Default minimum upload share percentage (`upload * 100 >= total * 70`).
pub const DEFAULT_MULTI_PEER_MIN_UPLOAD_PCT: u64 = 70;
/// Default maximum Top-10 peer upload share percentage (`top10 * 100 <= denom * 50`).
pub const DEFAULT_MULTI_PEER_MAX_TOP10_PCT: u64 = 50;
/// Default minimum active upload minutes for `MultiPeerUpload`.
pub const DEFAULT_MULTI_PEER_MIN_ACTIVE_MINUTES: u64 = 5;

/// Default minimum directional bytes for sustained rules (SI 1 Mbit/s * 600 s).
pub const DEFAULT_SUSTAINED_MIN_BYTES: u64 = 75_000_000;
/// Default minimum active directional minutes for sustained rules.
pub const DEFAULT_SUSTAINED_MIN_ACTIVE_MINUTES: u64 = 8;
/// Default minimum directional share percentage (`dir * 100 >= total * 80`).
pub const DEFAULT_SUSTAINED_MIN_SHARE_PCT: u64 = 80;

/// Default minimum bytes in EACH direction for `SustainedBidirectional` (50 MB up & 50 MB down).
pub const DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES: u64 = 50_000_000;
/// Default minimum active minutes in EACH direction for `SustainedBidirectional`.
pub const DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES: u64 = 7;

/// Default minimum distinct remote IPs for `DeviceMultiPeerUpload`.
pub const DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS: u64 = 200;
/// Default minimum upload bytes for `DeviceMultiPeerUpload` (64 MiB).
pub const DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES: u64 = 67_108_864;
/// Default minimum upload share percentage for `DeviceMultiPeerUpload` (`upload * 100 >= total * 60`).
pub const DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_PCT: u64 = 60;
/// Default maximum Top-10 peer upload share percentage for `DeviceMultiPeerUpload`.
pub const DEFAULT_DEVICE_MULTI_PEER_MAX_TOP10_PCT: u64 = 50;
/// Default minimum active upload minutes for `DeviceMultiPeerUpload`.
pub const DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES: u64 = 5;

/// Default per-minute byte threshold for an active minute (64 KiB/min).
pub const DEFAULT_ACTIVE_MINUTE_BYTES: u64 = 65_536;
/// High sensitivity per-minute threshold for `MultiPeerUpload` (256 KiB/min).
pub const SENSITIVITY_MULTI_PEER_HIGH_MINUTE_BYTES: u64 = 262_144;
/// High sensitivity per-minute threshold for sustained rules (0.1 Mbit/s * 60 s).
pub const SENSITIVITY_SUSTAINED_HIGH_MINUTE_BYTES: u64 = 750_000;

const EST_GROUP_BASE_BYTES: u64 = 256;
const EST_PEER_ENTRY_BYTES: u64 = 96;
const EST_REMOTE_PORT_ENTRY_BYTES: u64 = 32;
const EST_MINUTE_ENTRY_BYTES: u64 = 48;
const EST_SESSION_BASE_BYTES: u64 = 64;
const EST_OUTPUT_RECORD_BASE_BYTES: u64 = 384;
const EST_RULE_HIT_BASE_BYTES: u64 = 48;
const EST_REASON_CODE_ENTRY_BYTES: u64 = 8;

/// Explicit threshold definition for counting an active minute.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveMinuteThreshold {
    /// Any minute with strictly positive bytes (`bytes > 0`).
    AnyPositive,
    /// Any minute with at least the specified byte count (`bytes >= min_bytes`).
    AtLeastBytes(u64),
}

impl ActiveMinuteThreshold {
    /// Returns `true` when `bytes` qualifies the minute as active.
    #[must_use]
    pub const fn is_active(self, bytes: u64) -> bool {
        match self {
            Self::AnyPositive => bytes > 0,
            Self::AtLeastBytes(min_bytes) => bytes >= min_bytes,
        }
    }
}

/// Denominator used for the Top-10 peer upload concentration bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Top10Denominator {
    /// Compare `top10_peer_upload_bytes` against `upload_bytes` (default).
    UploadBytes,
    /// Compare `top10_peer_upload_bytes` against `upload_bytes + download_bytes`.
    TotalBytes,
}

/// Configurable fixed-point thresholds for behavior rule evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorRuleConfig {
    pub rule_version: String,
    /// Required window duration in milliseconds. `None` allows 5/10/30m sensitivity studies.
    pub required_window_ms: Option<i64>,
    pub multi_peer_min_remote_ips: u64,
    pub multi_peer_min_upload_bytes: u64,
    pub multi_peer_min_upload_pct: u64,
    pub multi_peer_max_top10_pct: u64,
    pub multi_peer_top10_denominator: Top10Denominator,
    pub multi_peer_min_active_minutes: u64,
    pub multi_peer_active_minute_threshold: ActiveMinuteThreshold,
    pub sustained_min_bytes: u64,
    pub sustained_min_active_minutes: u64,
    pub sustained_active_minute_threshold: ActiveMinuteThreshold,
    pub sustained_min_share_pct: u64,
    #[serde(default)]
    pub enable_sustained_bidirectional: bool,
    #[serde(default = "default_bidirectional_min_direction_bytes")]
    pub bidirectional_min_direction_bytes: u64,
    #[serde(default = "default_bidirectional_min_active_minutes")]
    pub bidirectional_min_active_minutes: u64,
    #[serde(default)]
    pub enable_device_multi_peer_upload: bool,
    #[serde(default = "default_device_multi_peer_min_remote_ips")]
    pub device_multi_peer_min_remote_ips: u64,
    #[serde(default = "default_device_multi_peer_min_upload_bytes")]
    pub device_multi_peer_min_upload_bytes: u64,
    #[serde(default = "default_device_multi_peer_min_upload_pct")]
    pub device_multi_peer_min_upload_pct: u64,
    #[serde(default = "default_device_multi_peer_max_top10_pct")]
    pub device_multi_peer_max_top10_pct: u64,
    #[serde(default = "default_device_multi_peer_min_active_minutes")]
    pub device_multi_peer_min_active_minutes: u64,
}

const fn default_bidirectional_min_direction_bytes() -> u64 {
    DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES
}

const fn default_bidirectional_min_active_minutes() -> u64 {
    DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES
}

const fn default_device_multi_peer_min_remote_ips() -> u64 {
    DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS
}

const fn default_device_multi_peer_min_upload_bytes() -> u64 {
    DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES
}

const fn default_device_multi_peer_min_upload_pct() -> u64 {
    DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_PCT
}

const fn default_device_multi_peer_max_top10_pct() -> u64 {
    DEFAULT_DEVICE_MULTI_PEER_MAX_TOP10_PCT
}

const fn default_device_multi_peer_min_active_minutes() -> u64 {
    DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES
}

impl Default for BehaviorRuleConfig {
    fn default() -> Self {
        Self {
            rule_version: DEFAULT_RULE_VERSION.to_owned(),
            required_window_ms: Some(STANDARD_WINDOW_DURATION_MS),
            multi_peer_min_remote_ips: DEFAULT_MULTI_PEER_MIN_REMOTE_IPS,
            multi_peer_min_upload_bytes: DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
            multi_peer_min_upload_pct: DEFAULT_MULTI_PEER_MIN_UPLOAD_PCT,
            multi_peer_max_top10_pct: DEFAULT_MULTI_PEER_MAX_TOP10_PCT,
            multi_peer_top10_denominator: Top10Denominator::UploadBytes,
            multi_peer_min_active_minutes: DEFAULT_MULTI_PEER_MIN_ACTIVE_MINUTES,
            multi_peer_active_minute_threshold: ActiveMinuteThreshold::AtLeastBytes(
                DEFAULT_ACTIVE_MINUTE_BYTES,
            ),
            sustained_min_bytes: DEFAULT_SUSTAINED_MIN_BYTES,
            sustained_min_active_minutes: DEFAULT_SUSTAINED_MIN_ACTIVE_MINUTES,
            sustained_active_minute_threshold: ActiveMinuteThreshold::AtLeastBytes(
                DEFAULT_ACTIVE_MINUTE_BYTES,
            ),
            sustained_min_share_pct: DEFAULT_SUSTAINED_MIN_SHARE_PCT,
            enable_sustained_bidirectional: false,
            bidirectional_min_direction_bytes: DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES,
            bidirectional_min_active_minutes: DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES,
            enable_device_multi_peer_upload: false,
            device_multi_peer_min_remote_ips: DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS,
            device_multi_peer_min_upload_bytes: DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES,
            device_multi_peer_min_upload_pct: DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_PCT,
            device_multi_peer_max_top10_pct: DEFAULT_DEVICE_MULTI_PEER_MAX_TOP10_PCT,
            device_multi_peer_min_active_minutes: DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES,
        }
    }
}

impl BehaviorRuleConfig {
    /// Returns the extended `tb-v2` rule configuration enabling `SustainedBidirectional`
    /// and `DeviceMultiPeerUpload` in addition to the three `tb-v1` rules.
    #[must_use]
    pub fn tb_v2() -> Self {
        Self {
            rule_version: TB_V2_RULE_VERSION.to_owned(),
            enable_sustained_bidirectional: true,
            enable_device_multi_peer_upload: true,
            ..Self::default()
        }
    }
}

/// Returns the default `tb-v1` configuration plus all sensitivity study variants.
#[must_use]
pub fn default_sensitivity_configs() -> Vec<BehaviorRuleConfig> {
    let baseline = BehaviorRuleConfig::default();

    let active_gt0 = BehaviorRuleConfig {
        rule_version: "tb-v1-active-gt0".to_owned(),
        multi_peer_active_minute_threshold: ActiveMinuteThreshold::AnyPositive,
        sustained_active_minute_threshold: ActiveMinuteThreshold::AnyPositive,
        ..baseline.clone()
    };

    let active_high = BehaviorRuleConfig {
        rule_version: "tb-v1-active-high".to_owned(),
        multi_peer_active_minute_threshold: ActiveMinuteThreshold::AtLeastBytes(
            SENSITIVITY_MULTI_PEER_HIGH_MINUTE_BYTES,
        ),
        sustained_active_minute_threshold: ActiveMinuteThreshold::AtLeastBytes(
            SENSITIVITY_SUSTAINED_HIGH_MINUTE_BYTES,
        ),
        ..baseline.clone()
    };

    let top10_total = BehaviorRuleConfig {
        rule_version: "tb-v1-top10-total".to_owned(),
        multi_peer_top10_denominator: Top10Denominator::TotalBytes,
        ..baseline.clone()
    };

    vec![baseline, active_gt0, active_high, top10_total]
}

/// Mathematically proven necessary condition pre-filter for device-level Internet totals.
///
/// Never uses approximate fan-out or unknown bytes as a hard exclusion filter.
#[must_use]
pub const fn is_device_candidate_for_rule(
    rule: BehaviorRuleId,
    device_upload_bytes: u64,
    device_download_bytes: u64,
    config: &BehaviorRuleConfig,
) -> bool {
    match rule {
        BehaviorRuleId::MultiPeerUpload => {
            device_upload_bytes >= config.multi_peer_min_upload_bytes
        }
        BehaviorRuleId::SustainedUpload => device_upload_bytes >= config.sustained_min_bytes,
        BehaviorRuleId::SustainedDownload => device_download_bytes >= config.sustained_min_bytes,
        BehaviorRuleId::SustainedBidirectional => {
            config.enable_sustained_bidirectional
                && device_upload_bytes >= config.bidirectional_min_direction_bytes
                && device_download_bytes >= config.bidirectional_min_direction_bytes
        }
        BehaviorRuleId::DeviceMultiPeerUpload => {
            config.enable_device_multi_peer_upload
                && device_upload_bytes >= config.device_multi_peer_min_upload_bytes
        }
    }
}

/// Mathematically proven necessary condition pre-filter for port-level
/// `MultiPeerUpload` evaluation.
///
/// Only ports whose total Internet upload bytes meet `multi_peer_min_upload_bytes`
/// can ever match `MultiPeerUpload`; skipping lower-volume ephemeral client ports
/// preserves 100% recall while avoiding group-budget exhaustion on busy clients.
#[must_use]
pub const fn is_port_candidate_for_multi_peer(
    port_upload_bytes: u64,
    config: &BehaviorRuleConfig,
) -> bool {
    port_upload_bytes >= config.multi_peer_min_upload_bytes
}

/// Returns `true` if a device meets the necessary byte precondition for at least one rule.
#[must_use]
pub const fn is_device_any_rule_candidate(
    device_upload_bytes: u64,
    device_download_bytes: u64,
    config: &BehaviorRuleConfig,
) -> bool {
    is_device_candidate_for_rule(
        BehaviorRuleId::MultiPeerUpload,
        device_upload_bytes,
        device_download_bytes,
        config,
    ) || is_device_candidate_for_rule(
        BehaviorRuleId::SustainedUpload,
        device_upload_bytes,
        device_download_bytes,
        config,
    ) || is_device_candidate_for_rule(
        BehaviorRuleId::SustainedDownload,
        device_upload_bytes,
        device_download_bytes,
        config,
    ) || is_device_candidate_for_rule(
        BehaviorRuleId::SustainedBidirectional,
        device_upload_bytes,
        device_download_bytes,
        config,
    ) || is_device_candidate_for_rule(
        BehaviorRuleId::DeviceMultiPeerUpload,
        device_upload_bytes,
        device_download_bytes,
        config,
    )
}

/// Constructs a complete, lossless `BehaviorCoverage` covering `window`.
#[must_use]
pub fn complete_coverage(window: BehaviorWindow) -> BehaviorCoverage {
    BehaviorCoverage {
        basis: BehaviorBasis::ContributionMinute,
        requested_from_ms: window.from_ms(),
        requested_to_ms: window.to_ms(),
        effective_from_ms: window.from_ms(),
        effective_to_ms: window.to_ms(),
        retained_from_ms: Some(window.from_ms()),
        retention_clipped: false,
        history_unconfirmed: false,
        scan_partial: false,
        detail_loss: BehaviorDetailLoss {
            known: true,
            rows: 0,
            bytes: 0,
            first_ms: None,
            last_ms: None,
            since_ms: Some(window.from_ms()),
            overlaps_window: false,
        },
        completeness: BehaviorCompleteness::Complete,
        reason_codes: BTreeSet::new(),
    }
}

/// Returns `true` when coverage is internally complete and carries no degradation signals.
#[must_use]
pub fn is_coverage_complete(coverage: &BehaviorCoverage) -> bool {
    coverage.completeness == BehaviorCompleteness::Complete
        && coverage.effective_from_ms == coverage.requested_from_ms
        && coverage.effective_to_ms == coverage.requested_to_ms
        && !coverage.retention_clipped
        && !coverage.history_unconfirmed
        && !coverage.scan_partial
        && coverage.detail_loss.known
        && coverage
            .detail_loss
            .since_ms
            .is_some_and(|since| since <= coverage.effective_from_ms)
        && !coverage.detail_loss.overlaps_window
        && !(coverage.detail_loss.rows > 0
            && (coverage.detail_loss.first_ms.is_none() || coverage.detail_loss.last_ms.is_none()))
        && coverage.reason_codes.is_empty()
}

/// Returns `true` when coverage is complete and its requested and effective bounds exactly
/// match `window`.
#[must_use]
pub fn is_coverage_complete_for_window(
    window: BehaviorWindow,
    coverage: &BehaviorCoverage,
) -> bool {
    coverage.requested_from_ms == window.from_ms()
        && coverage.requested_to_ms == window.to_ms()
        && coverage.effective_from_ms == window.from_ms()
        && coverage.effective_to_ms == window.to_ms()
        && is_coverage_complete(coverage)
}

/// Fixed-point evaluation of `MultiPeerUpload` on port-level features.
#[must_use]
pub fn evaluate_multi_peer_upload(
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> bool {
    if features.distinct_remote_ips < config.multi_peer_min_remote_ips {
        return false;
    }
    if features.upload_bytes < config.multi_peer_min_upload_bytes {
        return false;
    }
    if features.active_upload_minutes < config.multi_peer_min_active_minutes {
        return false;
    }

    let upload = u128::from(features.upload_bytes);
    let total = upload + u128::from(features.download_bytes);
    if total == 0 {
        return false;
    }
    if upload.saturating_mul(100)
        < total.saturating_mul(u128::from(config.multi_peer_min_upload_pct))
    {
        return false;
    }

    let top10_denom = match config.multi_peer_top10_denominator {
        Top10Denominator::UploadBytes => upload,
        Top10Denominator::TotalBytes => total,
    };
    if top10_denom == 0 {
        return false;
    }
    u128::from(features.top10_peer_upload_bytes).saturating_mul(100)
        <= top10_denom.saturating_mul(u128::from(config.multi_peer_max_top10_pct))
}

/// Fixed-point evaluation of `SustainedUpload` on device-level features.
#[must_use]
pub fn evaluate_sustained_upload(
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> bool {
    evaluate_sustained_direction(
        features.upload_bytes,
        features.download_bytes,
        features.active_upload_minutes,
        config,
    )
}

/// Fixed-point evaluation of `SustainedDownload` on device-level features.
#[must_use]
pub fn evaluate_sustained_download(
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> bool {
    evaluate_sustained_direction(
        features.download_bytes,
        features.upload_bytes,
        features.active_download_minutes,
        config,
    )
}

/// Fixed-point evaluation of `SustainedBidirectional` on device-level features.
///
/// Matches devices sustaining high volume and active minutes in BOTH upload and
/// download directions simultaneously, where single-direction share rules miss.
#[must_use]
pub fn evaluate_sustained_bidirectional(
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> bool {
    features.upload_bytes >= config.bidirectional_min_direction_bytes
        && features.download_bytes >= config.bidirectional_min_direction_bytes
        && features.active_upload_minutes >= config.bidirectional_min_active_minutes
        && features.active_download_minutes >= config.bidirectional_min_active_minutes
}

/// Fixed-point evaluation of `DeviceMultiPeerUpload` on device-level features.
///
/// Matches devices distributing upload bytes across many remote IPs across
/// multiple local client ports, complementing single-port `MultiPeerUpload`.
#[must_use]
pub fn evaluate_device_multi_peer_upload(
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> bool {
    if features.distinct_remote_ips < config.device_multi_peer_min_remote_ips {
        return false;
    }
    if features.upload_bytes < config.device_multi_peer_min_upload_bytes {
        return false;
    }
    if features.active_upload_minutes < config.device_multi_peer_min_active_minutes {
        return false;
    }

    let upload = u128::from(features.upload_bytes);
    let total = upload + u128::from(features.download_bytes);
    if total == 0 {
        return false;
    }
    if upload.saturating_mul(100)
        < total.saturating_mul(u128::from(config.device_multi_peer_min_upload_pct))
    {
        return false;
    }

    let top10_denom = match config.multi_peer_top10_denominator {
        Top10Denominator::UploadBytes => upload,
        Top10Denominator::TotalBytes => total,
    };
    if top10_denom == 0 {
        return false;
    }
    u128::from(features.top10_peer_upload_bytes).saturating_mul(100)
        <= top10_denom.saturating_mul(u128::from(config.device_multi_peer_max_top10_pct))
}

fn evaluate_sustained_direction(
    dir_bytes: u64,
    other_bytes: u64,
    active_minutes: u64,
    config: &BehaviorRuleConfig,
) -> bool {
    if dir_bytes < config.sustained_min_bytes {
        return false;
    }
    if active_minutes < config.sustained_min_active_minutes {
        return false;
    }

    let dir = u128::from(dir_bytes);
    let total = dir + u128::from(other_bytes);
    total > 0
        && dir.saturating_mul(100)
            >= total.saturating_mul(u128::from(config.sustained_min_share_pct))
}

/// Evaluates applicable rules for one group, returning an empty map when coverage is incomplete,
/// the group is non-Internet or unidentified, or the window duration does not match
/// `config.required_window_ms`.
#[must_use]
pub fn evaluate_rules_for_group(
    window: BehaviorWindow,
    coverage: &BehaviorCoverage,
    group: BehaviorGroupKey,
    features: &BehaviorFeatureSummary,
    config: &BehaviorRuleConfig,
) -> BTreeMap<BehaviorRuleId, BehaviorRuleHit> {
    let mut rules = BTreeMap::new();
    if !is_coverage_complete_for_window(window, coverage) {
        return rules;
    }
    if group_scope(group) != BehaviorScope::Internet
        || group_device_id(group) == DeviceId::UNIDENTIFIED
    {
        return rules;
    }
    if let Some(required_ms) = config.required_window_ms
        && window.duration_ms() != required_ms
    {
        return rules;
    }

    match group {
        BehaviorGroupKey::Port(_) => {
            rules.insert(
                BehaviorRuleId::MultiPeerUpload,
                BehaviorRuleHit {
                    rule_version: config.rule_version.clone(),
                    hit: evaluate_multi_peer_upload(features, config),
                },
            );
        }
        BehaviorGroupKey::Device(_) => {
            rules.insert(
                BehaviorRuleId::SustainedUpload,
                BehaviorRuleHit {
                    rule_version: config.rule_version.clone(),
                    hit: evaluate_sustained_upload(features, config),
                },
            );
            rules.insert(
                BehaviorRuleId::SustainedDownload,
                BehaviorRuleHit {
                    rule_version: config.rule_version.clone(),
                    hit: evaluate_sustained_download(features, config),
                },
            );
            if config.enable_sustained_bidirectional {
                rules.insert(
                    BehaviorRuleId::SustainedBidirectional,
                    BehaviorRuleHit {
                        rule_version: config.rule_version.clone(),
                        hit: evaluate_sustained_bidirectional(features, config),
                    },
                );
            }
            if config.enable_device_multi_peer_upload {
                rules.insert(
                    BehaviorRuleId::DeviceMultiPeerUpload,
                    BehaviorRuleHit {
                        rule_version: config.rule_version.clone(),
                        hit: evaluate_device_multi_peer_upload(features, config),
                    },
                );
            }
        }
    }

    rules
}

/// Result of evaluating a window of contribution slices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BehaviorEvaluationOutput {
    pub window: BehaviorWindow,
    pub coverage: BehaviorCoverage,
    pub records: Vec<BehaviorJsonlRecord>,
    pub rows_examined: u64,
    pub groups_tracked: usize,
    pub peer_entries_tracked: usize,
    pub estimated_memory_bytes: u64,
}

/// Result of one sensitivity configuration evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SensitivityEvaluation {
    pub rule_version: String,
    pub config: BehaviorRuleConfig,
    pub output: BehaviorEvaluationOutput,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BytePair {
    upload_bytes: u64,
    download_bytes: u64,
}

impl BytePair {
    fn add(&mut self, upload: u64, download: u64, overflow: &mut bool) {
        self.upload_bytes = checked_add_flag(self.upload_bytes, upload, overflow);
        self.download_bytes = checked_add_flag(self.download_bytes, download, overflow);
    }
}

#[derive(Default)]
struct GroupAccumulator {
    upload_bytes: u64,
    download_bytes: u64,
    unknown_bytes: u64,
    peers: BTreeMap<CanonicalIp, BytePair>,
    remote_ports: BTreeSet<u16>,
    sessions: BTreeSet<String>,
    minutes: BTreeMap<i64, BytePair>,
}

impl GroupAccumulator {
    fn add_slice_totals(&mut self, record: &FeatureInput, overflow: &mut bool) {
        self.upload_bytes = checked_add_flag(self.upload_bytes, record.upload_bytes, overflow);
        self.download_bytes =
            checked_add_flag(self.download_bytes, record.download_bytes, overflow);
        if record.is_unknown {
            let slice_total =
                checked_add_flag(record.upload_bytes, record.download_bytes, overflow);
            self.unknown_bytes = checked_add_flag(self.unknown_bytes, slice_total, overflow);
        }
    }

    fn update_minute(
        &mut self,
        record: &FeatureInput,
        max_memory_bytes: u64,
        mem_bytes: &mut u64,
        overflow: &mut bool,
        budget_reason: &mut Option<BehaviorReasonCode>,
    ) {
        if let Some(minute) = self.minutes.get_mut(&record.window_minute_ms) {
            minute.add(record.upload_bytes, record.download_bytes, overflow);
        } else if mem_bytes.saturating_add(EST_MINUTE_ENTRY_BYTES) <= max_memory_bytes {
            *mem_bytes = mem_bytes.saturating_add(EST_MINUTE_ENTRY_BYTES);
            self.minutes.insert(
                record.window_minute_ms,
                BytePair {
                    upload_bytes: record.upload_bytes,
                    download_bytes: record.download_bytes,
                },
            );
        } else {
            budget_reason.get_or_insert(BehaviorReasonCode::BudgetMemoryExceeded);
        }
    }

    fn update_peer(
        &mut self,
        record: &FeatureInput,
        budget: &BehaviorBudget,
        peer_entries: &mut usize,
        mem_bytes: &mut u64,
        overflow: &mut bool,
        budget_reason: &mut Option<BehaviorReasonCode>,
    ) -> bool {
        if let Some(peer) = self.peers.get_mut(&record.remote_ip) {
            peer.add(record.upload_bytes, record.download_bytes, overflow);
            return true;
        }
        if *peer_entries >= budget.max_peers {
            budget_reason.get_or_insert(BehaviorReasonCode::BudgetPeersExceeded);
            return false;
        }
        if mem_bytes.saturating_add(EST_PEER_ENTRY_BYTES) > budget.max_memory_bytes {
            budget_reason.get_or_insert(BehaviorReasonCode::BudgetMemoryExceeded);
            return false;
        }
        *mem_bytes = mem_bytes.saturating_add(EST_PEER_ENTRY_BYTES);
        *peer_entries += 1;
        self.peers.insert(
            record.remote_ip,
            BytePair {
                upload_bytes: record.upload_bytes,
                download_bytes: record.download_bytes,
            },
        );
        true
    }

    fn update_port_and_session(
        &mut self,
        record: &FeatureInput,
        max_memory_bytes: u64,
        mem_bytes: &mut u64,
        budget_reason: &mut Option<BehaviorReasonCode>,
    ) {
        if !self.remote_ports.contains(&record.remote_port) {
            if mem_bytes.saturating_add(EST_REMOTE_PORT_ENTRY_BYTES) <= max_memory_bytes {
                *mem_bytes = mem_bytes.saturating_add(EST_REMOTE_PORT_ENTRY_BYTES);
                self.remote_ports.insert(record.remote_port);
            } else {
                budget_reason.get_or_insert(BehaviorReasonCode::BudgetMemoryExceeded);
            }
        }

        if !self.sessions.contains(&record.session_id) {
            let session_cost = EST_SESSION_BASE_BYTES
                .saturating_add(u64::try_from(record.session_id.len()).unwrap_or(u64::MAX));
            if mem_bytes.saturating_add(session_cost) <= max_memory_bytes {
                *mem_bytes = mem_bytes.saturating_add(session_cost);
                self.sessions.insert(record.session_id.clone());
            } else {
                budget_reason.get_or_insert(BehaviorReasonCode::BudgetMemoryExceeded);
            }
        }
    }

    fn summarize(
        &self,
        minute_threshold: ActiveMinuteThreshold,
        overflow: &mut bool,
    ) -> BehaviorFeatureSummary {
        let mut active_upload_minutes = 0_u64;
        let mut active_download_minutes = 0_u64;
        for minute in self.minutes.values() {
            if minute_threshold.is_active(minute.upload_bytes) {
                active_upload_minutes += 1;
            }
            if minute_threshold.is_active(minute.download_bytes) {
                active_download_minutes += 1;
            }
        }

        let mut bidirectional_peers = 0_u64;
        let mut top10: [Option<(u64, CanonicalIp)>; 10] = [None; 10];
        let mut top10_len = 0_usize;
        for (&remote_ip, traffic) in &self.peers {
            if traffic.upload_bytes > 0 && traffic.download_bytes > 0 {
                bidirectional_peers += 1;
            }
            insert_top10(
                &mut top10,
                &mut top10_len,
                (traffic.upload_bytes, remote_ip),
            );
        }

        let mut top10_peer_upload_bytes = 0_u64;
        for &(bytes, _) in top10.iter().take(top10_len).flatten() {
            top10_peer_upload_bytes = checked_add_flag(top10_peer_upload_bytes, bytes, overflow);
        }

        BehaviorFeatureSummary {
            upload_bytes: self.upload_bytes,
            download_bytes: self.download_bytes,
            active_upload_minutes,
            active_download_minutes,
            distinct_remote_ips: u64::try_from(self.peers.len()).unwrap_or(u64::MAX),
            distinct_remote_ports: u64::try_from(self.remote_ports.len()).unwrap_or(u64::MAX),
            unique_sessions: u64::try_from(self.sessions.len()).unwrap_or(u64::MAX),
            bidirectional_peers,
            top10_peer_upload_bytes,
            unknown_bytes: self.unknown_bytes,
        }
    }
}

/// Streaming, budget-bounded accumulator for Internet behavior features and rules.
pub struct BehaviorEvaluator {
    window: BehaviorWindow,
    coverage: BehaviorCoverage,
    budget: BehaviorBudget,
    config: BehaviorRuleConfig,
    groups: BTreeMap<BehaviorGroupKey, GroupAccumulator>,
    rows_examined: u64,
    peer_entries_tracked: usize,
    estimated_memory_bytes: u64,
    counter_overflow: bool,
}

impl BehaviorEvaluator {
    /// Creates a new evaluator for `window` using `base_coverage`, `budget`, and `config`.
    #[must_use]
    pub fn new(
        window: BehaviorWindow,
        base_coverage: BehaviorCoverage,
        budget: BehaviorBudget,
        config: BehaviorRuleConfig,
    ) -> Self {
        let mut coverage = base_coverage;
        normalize_coverage_for_window(window, &mut coverage);
        Self {
            window,
            coverage,
            budget,
            config,
            groups: BTreeMap::new(),
            rows_examined: 0,
            peer_entries_tracked: 0,
            estimated_memory_bytes: 0,
            counter_overflow: false,
        }
    }

    /// Streams one `FeatureInput` slice into the evaluator, enforcing all configured budgets.
    pub fn push(&mut self, record: &FeatureInput) {
        self.push_with_port_tracking(record, true);
    }

    /// Streams one `FeatureInput` slice into the evaluator, optionally skipping
    /// `PortGroupKey` accumulation when the caller has already proven via
    /// [`is_port_candidate_for_multi_peer`] that the port cannot match `MultiPeerUpload`.
    pub fn push_with_port_tracking(&mut self, record: &FeatureInput, track_port: bool) {
        if self.rows_examined > self.budget.max_rows {
            self.mark_budget_exceeded(BehaviorReasonCode::BudgetRowsExceeded);
            return;
        }
        self.rows_examined = self.rows_examined.saturating_add(1);
        if self.rows_examined > self.budget.max_rows {
            self.mark_budget_exceeded(BehaviorReasonCode::BudgetRowsExceeded);
            return;
        }

        if record.scope != BehaviorScope::Internet
            || !self.window.contains_minute(record.window_minute_ms)
            || record.window_minute_ms < self.coverage.effective_from_ms
            || record.window_minute_ms >= self.coverage.effective_to_ms
            || (record.upload_bytes == 0 && record.download_bytes == 0)
        {
            return;
        }

        let device_key = BehaviorGroupKey::Device(DeviceGroupKey {
            gateway_id: record.gateway_id,
            device_id: record.device_id,
            scope: BehaviorScope::Internet,
        });
        self.apply_to_group(device_key, record);

        if track_port {
            let port_key = BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: record.gateway_id,
                device_id: record.device_id,
                client_ip: record.client_ip,
                protocol: record.protocol,
                client_port: record.client_port,
                scope: BehaviorScope::Internet,
            });
            self.apply_to_group(port_key, record);
        }
    }

    /// Streams an iterator of `FeatureInput` items into the evaluator, stopping immediately
    /// after the overflow probe beyond `budget.max_rows`.
    pub fn extend<I>(&mut self, records: I)
    where
        I: IntoIterator,
        I::Item: Borrow<FeatureInput>,
    {
        for record in records {
            self.push(record.borrow());
            if self.rows_examined > self.budget.max_rows {
                break;
            }
        }
    }

    /// Finalizes feature summaries, evaluates applicable rules, and emits deterministic records
    /// sorted by `(window, group)`.
    ///
    /// When any resource budget truncation occurs, partial per-group state would depend on
    /// input arrival order, so `records` is cleared while preserving `coverage` and runtime
    /// diagnostics for deterministic degraded output.
    #[must_use]
    pub fn finish(mut self) -> BehaviorEvaluationOutput {
        if has_budget_truncation(&self.coverage) {
            return BehaviorEvaluationOutput {
                window: self.window,
                coverage: self.coverage,
                records: Vec::new(),
                rows_examined: self.rows_examined,
                groups_tracked: self.groups.len(),
                peer_entries_tracked: self.peer_entries_tracked,
                estimated_memory_bytes: self.estimated_memory_bytes,
            };
        }

        let mut summaries = Vec::with_capacity(self.groups.len());
        let mut summarize_overflow = self.counter_overflow;

        for (&group_key, acc) in &self.groups {
            let threshold = match group_key {
                BehaviorGroupKey::Port(_) => self.config.multi_peer_active_minute_threshold,
                BehaviorGroupKey::Device(_) => self.config.sustained_active_minute_threshold,
            };
            let features = acc.summarize(threshold, &mut summarize_overflow);
            summaries.push((group_key, features));
        }

        if summarize_overflow {
            self.mark_counter_overflow();
        }

        let mut records = Vec::new();
        let reason_codes_mem = u64::try_from(self.coverage.reason_codes.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(EST_REASON_CODE_ENTRY_BYTES);
        let version_len = u64::try_from(self.config.rule_version.len()).unwrap_or(u64::MAX);

        for (group, features) in summaries {
            let rules = evaluate_rules_for_group(
                self.window,
                &self.coverage,
                group,
                &features,
                &self.config,
            );
            let rules_mem = u64::try_from(rules.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(EST_RULE_HIT_BASE_BYTES.saturating_add(version_len));
            let record_mem = EST_OUTPUT_RECORD_BASE_BYTES
                .saturating_add(reason_codes_mem)
                .saturating_add(rules_mem);
            if !self.try_charge_memory(record_mem) {
                records.clear();
                break;
            }
            records.push(BehaviorJsonlRecord {
                window: self.window,
                group,
                coverage: self.coverage.clone(),
                features,
                rules,
            });
        }

        BehaviorEvaluationOutput {
            window: self.window,
            coverage: self.coverage,
            records,
            rows_examined: self.rows_examined,
            groups_tracked: self.groups.len(),
            peer_entries_tracked: self.peer_entries_tracked,
            estimated_memory_bytes: self.estimated_memory_bytes,
        }
    }

    fn apply_to_group(&mut self, key: BehaviorGroupKey, record: &FeatureInput) {
        if !self.ensure_group_allocated(key) {
            return;
        }

        let mut overflow = false;
        let mut budget_reason = None;
        let mut peer_entries = self.peer_entries_tracked;
        let mut mem_bytes = self.estimated_memory_bytes;

        if let Some(group) = self.groups.get_mut(&key) {
            group.add_slice_totals(record, &mut overflow);
            group.update_minute(
                record,
                self.budget.max_memory_bytes,
                &mut mem_bytes,
                &mut overflow,
                &mut budget_reason,
            );
            if group.update_peer(
                record,
                &self.budget,
                &mut peer_entries,
                &mut mem_bytes,
                &mut overflow,
                &mut budget_reason,
            ) {
                group.update_port_and_session(
                    record,
                    self.budget.max_memory_bytes,
                    &mut mem_bytes,
                    &mut budget_reason,
                );
            }
        }

        self.peer_entries_tracked = peer_entries;
        self.estimated_memory_bytes = mem_bytes;

        if overflow {
            self.mark_counter_overflow();
        }
        if let Some(reason) = budget_reason {
            self.mark_budget_exceeded(reason);
        }
    }

    fn ensure_group_allocated(&mut self, key: BehaviorGroupKey) -> bool {
        if self.groups.contains_key(&key) {
            return true;
        }
        if self.groups.len() >= self.budget.max_groups {
            self.mark_budget_exceeded(BehaviorReasonCode::BudgetGroupsExceeded);
            return false;
        }
        if !self.try_charge_memory(EST_GROUP_BASE_BYTES) {
            return false;
        }
        self.groups.insert(key, GroupAccumulator::default());
        true
    }

    fn try_charge_memory(&mut self, bytes: u64) -> bool {
        let next = self.estimated_memory_bytes.saturating_add(bytes);
        if next > self.budget.max_memory_bytes {
            self.mark_budget_exceeded(BehaviorReasonCode::BudgetMemoryExceeded);
            return false;
        }
        self.estimated_memory_bytes = next;
        true
    }

    fn mark_budget_exceeded(&mut self, reason: BehaviorReasonCode) {
        self.coverage.scan_partial = true;
        self.coverage.reason_codes.insert(reason);
        if self.coverage.completeness == BehaviorCompleteness::Complete {
            self.coverage.completeness = BehaviorCompleteness::Partial;
        }
    }

    fn mark_counter_overflow(&mut self) {
        self.counter_overflow = true;
        self.coverage
            .reason_codes
            .insert(BehaviorReasonCode::CounterOverflow);
        if self.coverage.completeness == BehaviorCompleteness::Complete {
            self.coverage.completeness = BehaviorCompleteness::Partial;
        }
    }
}

/// Evaluates all behavior groups and rules over `inputs` in one deterministic pass.
#[must_use]
pub fn evaluate_behavior<I>(
    window: BehaviorWindow,
    base_coverage: BehaviorCoverage,
    budget: BehaviorBudget,
    config: BehaviorRuleConfig,
    inputs: I,
) -> BehaviorEvaluationOutput
where
    I: IntoIterator,
    I::Item: Borrow<FeatureInput>,
{
    let mut evaluator = BehaviorEvaluator::new(window, base_coverage, budget, config);
    evaluator.extend(inputs);
    evaluator.finish()
}

/// Evaluates `inputs` across each configuration in `configs` for sensitivity studies in a
/// single bounded pass without collecting the entire iterator up front.
#[must_use]
pub fn evaluate_sensitivity_matrix<'a, I>(
    window: BehaviorWindow,
    base_coverage: &BehaviorCoverage,
    budget: BehaviorBudget,
    configs: &[BehaviorRuleConfig],
    inputs: I,
) -> Vec<SensitivityEvaluation>
where
    I: IntoIterator<Item = &'a FeatureInput>,
{
    if configs.is_empty() {
        return Vec::new();
    }

    let mut evaluators: Vec<BehaviorEvaluator> = configs
        .iter()
        .map(|config| BehaviorEvaluator::new(window, base_coverage.clone(), budget, config.clone()))
        .collect();

    let mut rows_seen = 0_u64;
    for record in inputs {
        rows_seen = rows_seen.saturating_add(1);
        for evaluator in &mut evaluators {
            evaluator.push(record);
        }
        if rows_seen > budget.max_rows {
            break;
        }
    }

    configs
        .iter()
        .zip(evaluators)
        .map(|(config, evaluator)| SensitivityEvaluation {
            rule_version: config.rule_version.clone(),
            config: config.clone(),
            output: evaluator.finish(),
        })
        .collect()
}

/// Serializes deterministic JSONL records (one JSON line per record, sorted as given).
///
/// # Errors
/// Returns an error if `serde_json` serialization fails for any record.
pub fn encode_jsonl(records: &[BehaviorJsonlRecord]) -> Result<String, serde_json::Error> {
    let mut out = String::new();
    for record in records {
        out.push_str(&serde_json::to_string(record)?);
        out.push('\n');
    }
    Ok(out)
}

/// Reconciliation key spanning all scopes, gateways, devices, and minutes inside a window.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct BehaviorLedgerKey {
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub scope: BehaviorScope,
    pub window_minute_ms: i64,
}

/// Independent byte totals for window reconciliation across all scopes and directions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorLedgerTotals {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub unknown_bytes: u64,
}

/// Aggregated per-`(gateway, device, scope, minute)` ledger across all scopes.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BehaviorLedgerSummary {
    pub totals: BTreeMap<BehaviorLedgerKey, BehaviorLedgerTotals>,
    pub counter_overflow: bool,
}

/// Summarizes all in-window slices across every `BehaviorScope` and `Direction`
/// for zero-diff financial reconciliation alongside behavior feature extraction.
#[must_use]
pub fn summarize_ledger<I>(window: BehaviorWindow, inputs: I) -> BehaviorLedgerSummary
where
    I: IntoIterator,
    I::Item: Borrow<FeatureInput>,
{
    let mut summary = BehaviorLedgerSummary::default();
    for item in inputs {
        let record = item.borrow();
        if !window.contains_minute(record.window_minute_ms) {
            continue;
        }
        if record.upload_bytes == 0 && record.download_bytes == 0 {
            continue;
        }
        let key = BehaviorLedgerKey {
            gateway_id: record.gateway_id,
            device_id: record.device_id,
            scope: record.scope,
            window_minute_ms: record.window_minute_ms,
        };
        let entry = summary.totals.entry(key).or_default();
        entry.upload_bytes = checked_add_flag(
            entry.upload_bytes,
            record.upload_bytes,
            &mut summary.counter_overflow,
        );
        entry.download_bytes = checked_add_flag(
            entry.download_bytes,
            record.download_bytes,
            &mut summary.counter_overflow,
        );
        if record.is_unknown {
            let slice_total = checked_add_flag(
                record.upload_bytes,
                record.download_bytes,
                &mut summary.counter_overflow,
            );
            entry.unknown_bytes = checked_add_flag(
                entry.unknown_bytes,
                slice_total,
                &mut summary.counter_overflow,
            );
        }
    }
    summary
}

const fn checked_add_flag(lhs: u64, rhs: u64, overflow: &mut bool) -> u64 {
    if let Some(sum) = lhs.checked_add(rhs) {
        sum
    } else {
        *overflow = true;
        lhs.saturating_add(rhs)
    }
}

const fn group_scope(group: BehaviorGroupKey) -> BehaviorScope {
    match group {
        BehaviorGroupKey::Device(key) => key.scope,
        BehaviorGroupKey::Port(key) => key.scope,
    }
}

const fn group_device_id(group: BehaviorGroupKey) -> DeviceId {
    match group {
        BehaviorGroupKey::Device(key) => key.device_id,
        BehaviorGroupKey::Port(key) => key.device_id,
    }
}

fn insert_top10(
    top10: &mut [Option<(u64, CanonicalIp)>; 10],
    len: &mut usize,
    candidate: (u64, CanonicalIp),
) {
    let mut pos = *len;
    while pos > 0 {
        let prev = top10[pos - 1].expect("initialized prefix");
        let candidate_beats_prev =
            candidate.0 > prev.0 || (candidate.0 == prev.0 && candidate.1 < prev.1);
        if candidate_beats_prev {
            pos -= 1;
        } else {
            break;
        }
    }
    if pos >= top10.len() {
        return;
    }
    let new_len = (*len + 1).min(top10.len());
    let mut idx = new_len - 1;
    while idx > pos {
        top10[idx] = top10[idx - 1];
        idx -= 1;
    }
    top10[pos] = Some(candidate);
    *len = new_len;
}

fn has_budget_truncation(coverage: &BehaviorCoverage) -> bool {
    coverage.reason_codes.iter().any(|code| {
        matches!(
            code,
            BehaviorReasonCode::BudgetRowsExceeded
                | BehaviorReasonCode::BudgetMemoryExceeded
                | BehaviorReasonCode::BudgetTimeExceeded
                | BehaviorReasonCode::BudgetCandidatesExceeded
                | BehaviorReasonCode::BudgetGroupsExceeded
                | BehaviorReasonCode::BudgetPeersExceeded
        )
    })
}

fn normalize_coverage_for_window(window: BehaviorWindow, coverage: &mut BehaviorCoverage) {
    let is_clipped_effective_window = coverage.retention_clipped
        && coverage.effective_from_ms == window.from_ms()
        && coverage.effective_to_ms == window.to_ms()
        && coverage.requested_from_ms < coverage.effective_from_ms
        && coverage.requested_to_ms == coverage.effective_to_ms;
    if !is_clipped_effective_window
        && (coverage.requested_from_ms != window.from_ms()
            || coverage.requested_to_ms != window.to_ms())
    {
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::InvalidWindow);
    }
    if coverage.effective_from_ms != window.from_ms() || coverage.effective_to_ms != window.to_ms()
    {
        if coverage.retention_clipped
            || coverage
                .retained_from_ms
                .is_some_and(|retained| retained > window.from_ms())
        {
            coverage.retention_clipped = true;
            coverage
                .reason_codes
                .insert(BehaviorReasonCode::RetentionClipped);
        } else {
            coverage.scan_partial = true;
            coverage
                .reason_codes
                .insert(BehaviorReasonCode::ScanPartial);
        }
    }
    if !coverage.detail_loss.known
        || coverage
            .detail_loss
            .since_ms
            .is_none_or(|since| since > coverage.effective_from_ms)
    {
        coverage.history_unconfirmed = true;
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::HistoryUnconfirmed);
    }
    if coverage.detail_loss.overlaps_window
        || (coverage.detail_loss.rows > 0
            && (coverage.detail_loss.first_ms.is_none() || coverage.detail_loss.last_ms.is_none()))
    {
        coverage.detail_loss.overlaps_window = true;
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::DetailLossOverlap);
    }
    if coverage.retention_clipped {
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::RetentionClipped);
    }
    if coverage.history_unconfirmed {
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::HistoryUnconfirmed);
    }
    if coverage.scan_partial && coverage.reason_codes.is_empty() {
        coverage
            .reason_codes
            .insert(BehaviorReasonCode::ScanPartial);
    }
    if coverage.completeness == BehaviorCompleteness::Complete
        && !is_coverage_complete_for_window(window, coverage)
    {
        coverage.completeness = BehaviorCompleteness::Partial;
    }
}
