//! Sanitized synthetic fixtures and the shared data dictionary for offline
//! traffic behavior replay.
//!
//! Everything here is synthetic. Remote and client addresses come only from
//! the RFC 5737 documentation prefixes and RFC 3849 `2001:db8::/32`; device,
//! gateway and application identifiers are arbitrary small integers. No
//! production reader or rule implementation is imported, so the fixtures and
//! the independent oracle in this module stay valid evidence for later replay
//! tasks. See `README.md` for the data dictionary and the pinned digests.
//!
//! Later integration tests share the module with a plain declaration:
//!
//! ```ignore
//! mod behavior_fixtures;
//! ```
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::unused_self
)]
#![allow(dead_code)] // Consumed by replay tasks that land after this fixture set.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netqmon_storage::behavior::{
    BehaviorCompleteness, BehaviorDetailLoss, BehaviorFeatureSummary, BehaviorGroupKey,
    BehaviorReasonCode, BehaviorRuleId, BehaviorScope, BehaviorWindow, Direction, FeatureInput,
};
use netqmon_storage::engine::{
    ApplicationId, DeviceId, FlowSessionKey, GatewayId, IpVersion, session_id_string,
};
use sha2::{Digest, Sha256};

pub mod dictionary;
pub mod oracle;
pub mod scenarios;

pub use dictionary::gateway_text;

pub const MINUTE_MS: i64 = 60_000;
pub const WINDOW_5M_MS: i64 = 5 * MINUTE_MS;
pub const WINDOW_10M_MS: i64 = 10 * MINUTE_MS;
pub const WINDOW_30M_MS: i64 = 30 * MINUTE_MS;
pub const DAY_MS: i64 = 86_400_000;

/// 2023-10-01T00:00:00Z, aligned to a UTC day boundary.
pub const BASE_DAY_MS: i64 = 1_696_118_400_000;
/// Noon of the base day, away from midnight and retention seams.
pub const NOON_MS: i64 = BASE_DAY_MS + 43_200_000;

/// Version of the fixed-point rule set evaluated by the oracle.
pub const RULE_VERSION: &str = "tb-v1";

/// One minute is "active" for a direction once it carries this many bytes.
pub const ACTIVE_MINUTE_BYTES: u64 = 65_536;
pub const MULTI_PEER_MIN_DISTINCT_REMOTE_IPS: u64 = 500;
pub const MULTI_PEER_MIN_UPLOAD_BYTES: u64 = 67_108_864;
pub const MULTI_PEER_MIN_UPLOAD_SHARE_PCT: u128 = 70;
pub const MULTI_PEER_MAX_TOP10_SHARE_PCT: u128 = 50;
pub const MULTI_PEER_MIN_ACTIVE_UPLOAD_MINUTES: u64 = 5;
pub const SUSTAINED_MIN_DIRECTION_BYTES: u64 = 75_000_000;
pub const SUSTAINED_MIN_ACTIVE_MINUTES: u64 = 8;
pub const SUSTAINED_MIN_DIRECTION_SHARE_PCT: u128 = 80;

/// One additive ledger cell: a window, gateway, device, event minute and scope.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LedgerKey {
    pub window: BehaviorWindow,
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub minute_ms: i64,
    pub scope: BehaviorScope,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LedgerBytes {
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

impl LedgerBytes {
    pub fn add(&mut self, upload_bytes: u64, download_bytes: u64) {
        self.upload_bytes += upload_bytes;
        self.download_bytes += download_bytes;
    }
}

/// Stable per-device grouping inputs shared by fixture slices.
#[derive(Clone, Copy, Debug)]
pub struct TrafficContext {
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub scope: BehaviorScope,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub protocol: u8,
    pub application_id: ApplicationId,
    pub is_unknown: bool,
}

impl TrafficContext {
    /// Builds a directed slice. `Direction::Download` fills the download
    /// column; every other direction fills the upload column.
    pub fn slice(
        &self,
        minute_ms: i64,
        remote_ip: IpAddr,
        direction: Direction,
        bytes: u64,
    ) -> Slice {
        let (upload_bytes, download_bytes) = if direction == Direction::Download {
            (0, bytes)
        } else {
            (bytes, 0)
        };
        Slice {
            minute_ms,
            gateway_id: self.gateway_id,
            device_id: self.device_id,
            scope: self.scope,
            client_ip: self.client_ip,
            client_port: self.client_port,
            remote_ip,
            remote_port: 443,
            protocol: self.protocol,
            direction,
            started_at_ms: 0,
            upload_bytes,
            download_bytes,
            application_id: self.application_id,
            is_unknown: self.is_unknown,
        }
    }
}

/// One synthetic additive contribution before session identity is assigned.
#[derive(Clone, Debug)]
pub struct Slice {
    pub minute_ms: i64,
    pub gateway_id: GatewayId,
    pub device_id: DeviceId,
    pub scope: BehaviorScope,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub protocol: u8,
    pub direction: Direction,
    pub started_at_ms: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub application_id: ApplicationId,
    pub is_unknown: bool,
}

impl Slice {
    pub fn with_start(mut self, started_at_ms: u64) -> Self {
        self.started_at_ms = started_at_ms;
        self
    }

    pub fn with_remote_port(mut self, remote_port: u16) -> Self {
        self.remote_port = remote_port;
        self
    }

    /// Overrides both byte columns, for rows that are not purely directed.
    pub fn with_bytes(mut self, upload_bytes: u64, download_bytes: u64) -> Self {
        self.upload_bytes = upload_bytes;
        self.download_bytes = download_bytes;
        self
    }
}

/// Accumulates the canonical input stream and its expected ledger cell by cell.
pub struct FixtureWriter {
    windows: Vec<BehaviorWindow>,
    pub inputs: Vec<FeatureInput>,
    pub ledger: BTreeMap<LedgerKey, LedgerBytes>,
    pub out_of_window: LedgerBytes,
    pub superseded: Vec<FeatureInput>,
}

impl FixtureWriter {
    pub fn new(windows: Vec<BehaviorWindow>) -> Self {
        Self {
            windows,
            inputs: Vec::new(),
            ledger: BTreeMap::new(),
            out_of_window: LedgerBytes::default(),
            superseded: Vec::new(),
        }
    }

    pub fn push(&mut self, slice: Slice) -> FeatureInput {
        let input = Self::materialize(&slice);
        if input.upload_bytes > 0 || input.download_bytes > 0 {
            for window in &self.windows {
                if window.contains_minute(input.window_minute_ms) {
                    self.ledger
                        .entry(LedgerKey {
                            window: *window,
                            gateway_id: input.gateway_id,
                            device_id: input.device_id,
                            minute_ms: input.window_minute_ms,
                            scope: input.scope,
                        })
                        .or_default()
                        .add(input.upload_bytes, input.download_bytes);
                }
            }
            if !self
                .windows
                .iter()
                .any(|window| window.contains_minute(input.window_minute_ms))
            {
                self.out_of_window
                    .add(input.upload_bytes, input.download_bytes);
            }
        }
        self.inputs.push(input.clone());
        input
    }

    /// Records a row replaced by copy-on-write revision before the visible cut.
    pub fn push_superseded(&mut self, slice: Slice) -> FeatureInput {
        let input = Self::materialize(&slice);
        self.superseded.push(input.clone());
        input
    }

    fn materialize(slice: &Slice) -> FeatureInput {
        assert_eq!(
            slice.client_ip.is_ipv4(),
            slice.remote_ip.is_ipv4(),
            "client_ip and remote_ip must share address family for valid session_id"
        );
        assert_eq!(
            slice.is_unknown,
            dictionary::is_unknown_application(slice.application_id),
            "slice is_unknown must match application dictionary"
        );
        let started_at_ms = if slice.started_at_ms == 0 {
            u64::try_from(slice.minute_ms).unwrap_or(0)
        } else {
            slice.started_at_ms
        };
        let key = FlowSessionKey {
            gateway_id: slice.gateway_id,
            ip_version: if slice.client_ip.is_ipv4() {
                IpVersion::V4
            } else {
                IpVersion::V6
            },
            protocol: slice.protocol,
            client_ip: slice.client_ip,
            client_port: slice.client_port,
            remote_ip: slice.remote_ip,
            remote_port: slice.remote_port,
            direction: slice.direction,
            started_at_ms,
        };
        FeatureInput {
            window_minute_ms: slice.minute_ms,
            gateway_id: slice.gateway_id,
            device_id: slice.device_id,
            scope: slice.scope,
            session_id: session_id_string(&key, &gateway_text(slice.gateway_id)),
            client_ip: slice.client_ip.into(),
            client_port: slice.client_port,
            remote_ip: slice.remote_ip.into(),
            remote_port: slice.remote_port,
            protocol: slice.protocol,
            direction: slice.direction,
            started_at_ms,
            upload_bytes: slice.upload_bytes,
            download_bytes: slice.download_bytes,
            application_id: slice.application_id,
            is_unknown: slice.is_unknown,
        }
    }
}

/// Declared per-rule ground truth for one labeled group.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    pub multi_peer_upload: bool,
    pub sustained_upload: bool,
    pub sustained_download: bool,
}

impl Rules {
    pub const NONE: Self = Self {
        multi_peer_upload: false,
        sustained_upload: false,
        sustained_download: false,
    };

    pub fn to_map(self) -> BTreeMap<BehaviorRuleId, bool> {
        BTreeMap::from([
            (BehaviorRuleId::MultiPeerUpload, self.multi_peer_upload),
            (BehaviorRuleId::SustainedUpload, self.sustained_upload),
            (BehaviorRuleId::SustainedDownload, self.sustained_download),
        ])
    }
}

/// Declared feature totals for one labeled group, reduced independently of
/// [`oracle::feature_summary`] from the generator's own per-peer arithmetic.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExpectedFeatures {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_upload_minutes: u64,
    pub active_download_minutes: u64,
    pub distinct_remote_ips: u64,
    pub distinct_remote_ports: u64,
    pub unique_sessions: u64,
    pub bidirectional_peers: u64,
    pub top10_peer_upload_bytes: u64,
    pub unknown_bytes: u64,
}

impl ExpectedFeatures {
    /// Returns one human-readable line per mismatched field.
    pub fn diff(&self, actual: &BehaviorFeatureSummary) -> Vec<String> {
        let fields = [
            ("upload_bytes", self.upload_bytes, actual.upload_bytes),
            ("download_bytes", self.download_bytes, actual.download_bytes),
            (
                "active_upload_minutes",
                self.active_upload_minutes,
                actual.active_upload_minutes,
            ),
            (
                "active_download_minutes",
                self.active_download_minutes,
                actual.active_download_minutes,
            ),
            (
                "distinct_remote_ips",
                self.distinct_remote_ips,
                actual.distinct_remote_ips,
            ),
            (
                "distinct_remote_ports",
                self.distinct_remote_ports,
                actual.distinct_remote_ports,
            ),
            (
                "unique_sessions",
                self.unique_sessions,
                actual.unique_sessions,
            ),
            (
                "bidirectional_peers",
                self.bidirectional_peers,
                actual.bidirectional_peers,
            ),
            (
                "top10_peer_upload_bytes",
                self.top10_peer_upload_bytes,
                actual.top10_peer_upload_bytes,
            ),
            ("unknown_bytes", self.unknown_bytes, actual.unknown_bytes),
        ];
        fields
            .into_iter()
            .filter(|(_, expected, got)| expected != got)
            .map(|(name, expected, got)| format!("{name}: expected {expected} got {got}"))
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct GroupLabel {
    pub group: BehaviorGroupKey,
    pub features: ExpectedFeatures,
    pub rules: BTreeMap<BehaviorRuleId, bool>,
}

/// Declared coverage inputs for a clipped or lossy synthetic cut.
#[derive(Clone, Debug)]
pub struct CoverageSpec {
    pub requested: BehaviorWindow,
    pub retained_from_ms: Option<i64>,
    pub dropped_contributions: u64,
    pub detail_loss: BehaviorDetailLoss,
    pub expected_completeness: BehaviorCompleteness,
    pub expected_reason_codes: BTreeSet<BehaviorReasonCode>,
}

/// One reproducible fixture. `windows` holds the windows reconciled by the
/// oracle; for a retention-clipped request they are the effective bounds.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: &'static str,
    pub description: &'static str,
    pub windows: Vec<BehaviorWindow>,
    pub inputs: Vec<FeatureInput>,
    pub ledger: BTreeMap<LedgerKey, LedgerBytes>,
    pub out_of_window: LedgerBytes,
    pub labels: Vec<GroupLabel>,
    /// True when every observable group in the window carries a label.
    pub complete_labels: bool,
    pub coverage: Option<CoverageSpec>,
    /// Rows replaced by copy-on-write revision before the visible cut.
    pub superseded: Vec<FeatureInput>,
}

impl Scenario {
    pub fn window(&self) -> BehaviorWindow {
        self.windows[0]
    }
}

/// Whole-minute window starting at the synthetic noon anchor.
pub fn noon_window(duration_ms: i64) -> BehaviorWindow {
    BehaviorWindow::new(NOON_MS, NOON_MS + duration_ms).expect("aligned synthetic noon window")
}

/// Whole-minute window ending on the UTC midnight after the base day.
pub fn midnight_window(duration_ms: i64) -> BehaviorWindow {
    let end = BASE_DAY_MS + DAY_MS;
    BehaviorWindow::new(end - duration_ms, end).expect("aligned synthetic midnight window")
}

pub fn minute_at(window: BehaviorWindow, offset: usize) -> i64 {
    window.from_ms() + i64::try_from(offset).expect("minute offset fits") * MINUTE_MS
}

/// RFC 5737 documentation address. `block` selects one of the three `/24`s.
pub fn doc_v4(block: u8, host: u8) -> IpAddr {
    let prefix = match block % 3 {
        0 => [192, 0, 2],
        1 => [198, 51, 100],
        _ => [203, 0, 113],
    };
    IpAddr::V4(Ipv4Addr::new(prefix[0], prefix[1], prefix[2], host))
}

/// RFC 3849 documentation address inside `2001:db8::/32`.
pub fn doc_v6(host: u64) -> IpAddr {
    let mut octets = [0u8; 16];
    octets[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    octets[8..].copy_from_slice(&host.to_be_bytes());
    IpAddr::V6(Ipv6Addr::from(octets))
}

/// Deterministic synthetic remote peer. Indexes 0..768 cover the three RFC
/// 5737 `/24`s (768 addresses); higher indexes use RFC 3849.
pub fn peer_ip(index: u64) -> IpAddr {
    if index < 768 {
        let block = u8::try_from(index / 256).expect("block fits");
        let host = u8::try_from(index % 256).expect("host fits");
        doc_v4(block, host)
    } else {
        doc_v6(index)
    }
}

/// Deterministic peer list of `count` documentation addresses.
pub fn peer_list(count: usize) -> Vec<IpAddr> {
    (0..count)
        .map(|index| peer_ip(u64::try_from(index).expect("index fits")))
        .collect()
}

/// Splits `total` across `parts` buckets, front-loading the remainder.
pub fn split_total(total: u64, parts: usize) -> Vec<u64> {
    if parts == 0 {
        return Vec::new();
    }
    let parts_u64 = u64::try_from(parts).expect("bucket count fits");
    let base = total / parts_u64;
    let remainder = total % parts_u64;
    (0..parts)
        .map(|index| base + u64::from(u64::try_from(index).expect("index fits") < remainder))
        .collect()
}

/// Spreads `total` across `count` peers, front-loading the remainder.
pub fn spread(total: u64, count: usize) -> Vec<u64> {
    split_total(total, count)
}

pub fn sum(values: &[u64]) -> u64 {
    values.iter().sum()
}

/// Sum of the ten largest upload totals, ties irrelevant for the sum.
pub fn top10_sum(values: &[u64]) -> u64 {
    let mut ranked = values.to_vec();
    ranked.sort_unstable_by(|left, right| right.cmp(left));
    ranked.iter().take(10).sum()
}

/// Counts active minutes for a per-peer vector split over `minutes` buckets.
pub fn active_minutes(values: &[u64], minutes: usize) -> u64 {
    if minutes == 0 {
        return 0;
    }
    let mut per_minute = vec![0u64; minutes];
    for value in values {
        for (index, bytes) in split_total(*value, minutes).iter().enumerate() {
            per_minute[index] += bytes;
        }
    }
    let active = per_minute
        .iter()
        .filter(|bytes| **bytes >= ACTIVE_MINUTE_BYTES)
        .count();
    u64::try_from(active).expect("minute count fits")
}

/// The full ordered dataset: boundary, identity, retention and labeled cases.
pub fn dataset() -> Vec<Scenario> {
    scenarios::dataset()
}

pub fn scenario(name: &str) -> Scenario {
    dataset()
        .into_iter()
        .find(|candidate| candidate.name == name)
        .unwrap_or_else(|| panic!("unknown synthetic scenario {name}"))
}

/// Canonical newline-terminated JSONL for one input stream.
pub fn canonical_jsonl(inputs: &[FeatureInput]) -> String {
    let mut text = String::new();
    for input in inputs {
        let line = serde_json::to_string(input).expect("fixture input serializes");
        text.push_str(&line);
        text.push('\n');
    }
    text
}

pub fn scenario_digest(scenario: &Scenario) -> String {
    hex_digest(canonical_jsonl(&scenario.inputs).as_bytes())
}

/// SHA-256 over scenario names and canonical input lines in dataset order.
pub fn dataset_digest(scenarios: &[Scenario]) -> String {
    let mut bytes = Vec::new();
    for scenario in scenarios {
        bytes.extend_from_slice(scenario.name.as_bytes());
        bytes.push(b'\n');
        bytes.extend_from_slice(canonical_jsonl(&scenario.inputs).as_bytes());
    }
    hex_digest(&bytes)
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut text, "{byte:02x}").expect("hex output fits");
    }
    text
}

/// Pinned digest of [`dataset`]. Update it together with any fixture change.
pub const PINNED_DATASET_DIGEST: &str =
    "5ff85a39bb83a73946f7ac9ff4dde6b76f9de254c59195993b636c152ee208ca";

/// Pinned per-scenario digests of the canonical input streams.
pub const PINNED_SCENARIO_DIGESTS: &[(&str, &str)] = &[
    (
        "window_boundaries",
        "c78b4d96592dc48978db773726a823fd89d659e619e5c97aa5fcf4f5f7d1eb0d",
    ),
    (
        "cross_midnight",
        "78e85bc5be52cad99e109b0d283a9985d9877b9256b632cff33d0d1bb30e64d1",
    ),
    (
        "identity_edges",
        "3f577daf0e9cfb828ca1389c7a3f8044da9dc5f3b2f17cf597b69821aff2bfe6",
    ),
    (
        "revision_and_retention",
        "6943022f328a5cfdcc62bc4f741eacd2878a68e387422f3f0b28643a504d3667",
    ),
    (
        "positive_multi_peer_known_app",
        "fde32565631a769f491914174517e3f4e9ae91d31710ee279ece65fb5369be41",
    ),
    (
        "positive_multi_peer_unknown_app",
        "6f65cefd85c25d7cddfa80f2828c9a0cd9703e118bff174999e29fa36dcca84f",
    ),
    (
        "positive_sustained_upload_backup",
        "560ee4ee387387649ef38470b6691d1ba7fe592b2e3b51e9d564d07b8049dbb5",
    ),
    (
        "positive_sustained_download_update",
        "7c790ea4fcb004782931023b8662ecb3d722d2a2d6180fc78dd3bef4f1da306b",
    ),
    (
        "negative_high_fanout_browsing",
        "5bd4cdd79772c1e5431766fd2085a5cd26662647a6dbcc5bc6bbfcca9453912f",
    ),
    (
        "negative_bidirectional_call",
        "213b7496fecce8fa19f7b208f2e1ce65d669519a02cd4f1dce66329bf8715e62",
    ),
    (
        "negative_gaming_quic",
        "4732330a1773ae9adb95ec6e26cbd61926675f52c8b868bf75a9ed93f19eee08",
    ),
    (
        "negative_concentrated_upload",
        "b6738e5044604084264b103ad21c64f8a9eff183688145628c1d2e3a511a8fb2",
    ),
    (
        "negative_internal_scope",
        "bd98b936f1c0370044571919bf6eea535213aed4cffd096a17f181c8e6016f1e",
    ),
    (
        "threshold_multi_peer_exact",
        "c02d19508b848c2163616a44f07d779c51a2fa759a9fa4e6f162cf6f145d58d5",
    ),
    (
        "threshold_multi_peer_exact_edges",
        "08fcc59a84386e9aee9b28aedaddf180622575d52ad7acdc82e352d25cb8bad1",
    ),
    (
        "threshold_multi_peer_minute_bytes_below",
        "b8a2e9691dc85baa4d37ba36fac4044652369a6d63afd47de9ed64456a6e7312",
    ),
    (
        "threshold_multi_peer_peers_below",
        "d033179d479a7371ea0ed3324d3067fbcfc16eeb98e08d47748a2bb6d4038ca8",
    ),
    (
        "threshold_multi_peer_bytes_below",
        "3848d28d9b84d5312ae690e54fa857a317187397075975cada4858a43bad5239",
    ),
    (
        "threshold_multi_peer_top10_above",
        "05eadda9fa39cb383a8bd4e8a89ee230bf2ee614e6ad69c75819a46349808ae0",
    ),
    (
        "threshold_multi_peer_active_minutes_below",
        "7123d480df44d016a185473603cc6df291ea3d3634fff08bde0e6dd721bf27cd",
    ),
    (
        "threshold_multi_peer_share_below",
        "b6037e1241a1f174bd736ba66e454979c5b2743728acd508086067a5341b177f",
    ),
    (
        "threshold_sustained_upload_exact",
        "6ab22ec17a8453877f3e6ccf6d2a65f2986f2925ffc0954904855118c6ef134c",
    ),
    (
        "threshold_sustained_upload_bytes_below",
        "45fc23f03b6313092df5cce4dbc16e2afe1477029808fecc5f52d518e3746b6f",
    ),
    (
        "threshold_sustained_upload_minutes_below",
        "a29aee8a2e641bbdf38ca689aefe2be6dabf581e43e935613f8fef156eb6098d",
    ),
    (
        "threshold_sustained_upload_minute_bytes_below",
        "98c08a6c867a37aeaf43c1034fc3be68257176a881f75d26e662d1a4928dca05",
    ),
    (
        "threshold_sustained_upload_share_below",
        "b51893413832299976eeb7f5996dc033d9a2c3eeabcd2fbd22bde7c313276351",
    ),
    (
        "threshold_sustained_download_exact",
        "4cade0a3b22f5717a333079ec1ef413ee9adfe766cc89222f0047d43d1a97b1c",
    ),
    (
        "threshold_sustained_download_bytes_below",
        "728fa4fde787d52ff69c60bef092f3166bdba6179ab67965bbb73046e49b28ce",
    ),
    (
        "threshold_sustained_download_minutes_below",
        "e807c5d32e208e72e4838636ca90685ea3d15af6d6fe55d277acea4b889ead03",
    ),
    (
        "threshold_sustained_download_share_below",
        "324a2b26126bf7f0a274588c6decd82c743a352a115851f40723b2d980486e5d",
    ),
];
