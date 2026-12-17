//! Deterministic synthetic traffic behaviors for Demo Mode.
//!
//! The live scheduler only reacts to committed ingest events, while Demo Mode
//! writes synthetic minutes straight into the traffic engine. Instead of
//! running the scheduler against data it never observes, this module publishes
//! one coherent synthetic tick and the matching episode history, then keeps the
//! window rolling with the demo ingestion task so the Insights and client
//! detail behavior surfaces always render a real contract payload.

use std::net::{IpAddr, Ipv4Addr};

use netqmon_storage::behavior::rules::{STANDARD_WINDOW_DURATION_MS, complete_coverage};
use netqmon_storage::behavior::{
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorRuleId, BehaviorScope, BehaviorWindow,
    CanonicalIp, DeviceGroupKey, PortGroupKey,
};
use netqmon_storage::engine::{DeviceId, DictionaryKind, GatewayId};
use netqmon_storage::{BehaviorEpisodeRecord, Storage, StorageBackend};

use crate::behavior::cache::{
    BehaviorCacheHandle, BehaviorItem, DemoBehaviorCache, DemoBehaviorContents,
};
use crate::behavior::state_machine::{BehaviorLifecycleState, SlotOutcome};
use crate::demo::seed::{DEMO_DEVICES, DEMO_GATEWAY_ID};
use crate::{CollectorState, unix_time_ms};

const RULE_VERSION: &str = "tb-v1";
const RETENTION_DAYS: u32 = 30;
const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;

enum DemoGroup {
    Device,
    Port {
        ip: Ipv4Addr,
        protocol: u8,
        port: u16,
    },
}

struct DemoBehaviorPlan {
    hostname: &'static str,
    behavior: BehaviorRuleId,
    state: BehaviorLifecycleState,
    consecutive_hits: u64,
    /// Window end offsets, counted in windows, that keep an active episode
    /// stable while the demo keeps running.
    active_for_windows: i64,
    group: DemoGroup,
    features: BehaviorFeatureSummary,
}

struct DemoIdentity {
    hostname: &'static str,
    gateway: GatewayId,
    device: DeviceId,
    mac: [u8; 6],
}

/// Resolved episodes keep the history list representative without inventing
/// state outside the retention window.
struct DemoHistoryPlan {
    hostname: &'static str,
    behavior: BehaviorRuleId,
    started_ago: i64,
    ended_ago: i64,
    peak_hits: u64,
    features: BehaviorFeatureSummary,
}

#[allow(clippy::too_many_arguments)]
const fn features(
    upload_bytes: u64,
    download_bytes: u64,
    active_upload_minutes: u64,
    active_download_minutes: u64,
    distinct_remote_ips: u64,
    distinct_remote_ports: u64,
    unique_sessions: u64,
    bidirectional_peers: u64,
    top10_peer_upload_bytes: u64,
) -> BehaviorFeatureSummary {
    BehaviorFeatureSummary {
        upload_bytes,
        download_bytes,
        active_upload_minutes,
        active_download_minutes,
        distinct_remote_ips,
        distinct_remote_ports,
        unique_sessions,
        bidirectional_peers,
        top10_peer_upload_bytes,
        unknown_bytes: 0,
    }
}

/// One visible tick per edition. The plans describe traffic that the seeded
/// applications actually produce (4K streaming, cloud backup, `BitTorrent`).
const PLANS: &[DemoBehaviorPlan] = &[
    DemoBehaviorPlan {
        hostname: "demo-macbook-pro",
        behavior: BehaviorRuleId::SustainedDownload,
        state: BehaviorLifecycleState::Active,
        consecutive_hits: 6,
        active_for_windows: 5,
        group: DemoGroup::Device,
        features: features(42_000_000, 1_760_000_000, 3, 10, 6, 2, 24, 5, 38_000_000),
    },
    DemoBehaviorPlan {
        hostname: "demo-synology-nas",
        behavior: BehaviorRuleId::SustainedUpload,
        state: BehaviorLifecycleState::Active,
        consecutive_hits: 3,
        active_for_windows: 2,
        group: DemoGroup::Device,
        features: features(428_000_000, 21_000_000, 10, 4, 3, 1, 6, 1, 409_000_000),
    },
    DemoBehaviorPlan {
        hostname: "demo-ubuntu-server",
        behavior: BehaviorRuleId::DeviceMultiPeerUpload,
        state: BehaviorLifecycleState::Active,
        consecutive_hits: 4,
        active_for_windows: 3,
        group: DemoGroup::Device,
        features: features(96_000_000, 54_000_000, 8, 5, 236, 41, 812, 61, 21_000_000),
    },
    DemoBehaviorPlan {
        hostname: "demo-ubuntu-server",
        behavior: BehaviorRuleId::MultiPeerUpload,
        state: BehaviorLifecycleState::Observing,
        consecutive_hits: 1,
        active_for_windows: 1,
        group: DemoGroup::Port {
            ip: Ipv4Addr::new(192, 168, 50, 14),
            protocol: 17,
            port: 51413,
        },
        features: features(88_000_000, 47_000_000, 7, 4, 512, 1, 1_633, 88, 18_000_000),
    },
];

const HISTORY: &[DemoHistoryPlan] = &[
    DemoHistoryPlan {
        hostname: "demo-macbook-pro",
        behavior: BehaviorRuleId::SustainedDownload,
        started_ago: 2 * DAY_MS + 40 * MINUTE_MS,
        ended_ago: 2 * DAY_MS,
        peak_hits: 4,
        features: features(18_000_000, 2_310_000_000, 2, 10, 7, 2, 31, 6, 15_000_000),
    },
    DemoHistoryPlan {
        hostname: "demo-ps5",
        behavior: BehaviorRuleId::SustainedDownload,
        started_ago: 9 * HOUR_MS,
        ended_ago: 8 * HOUR_MS + 20 * MINUTE_MS,
        peak_hits: 5,
        features: features(6_000_000, 4_820_000_000, 1, 10, 4, 1, 12, 3, 5_000_000),
    },
    DemoHistoryPlan {
        hostname: "demo-ipad-air",
        behavior: BehaviorRuleId::SustainedDownload,
        started_ago: 26 * HOUR_MS,
        ended_ago: 25 * HOUR_MS + 30 * MINUTE_MS,
        peak_hits: 3,
        features: features(3_000_000, 1_120_000_000, 1, 10, 3, 1, 9, 2, 2_000_000),
    },
    DemoHistoryPlan {
        hostname: "demo-synology-nas",
        behavior: BehaviorRuleId::SustainedUpload,
        started_ago: 6 * HOUR_MS,
        ended_ago: 5 * HOUR_MS + 40 * MINUTE_MS,
        peak_hits: 4,
        features: features(512_000_000, 24_000_000, 10, 3, 3, 1, 5, 1, 493_000_000),
    },
];

fn align_minute(now_ms: u64) -> i64 {
    let minutes = i64::try_from(now_ms / 60_000).unwrap_or(i64::MAX);
    minutes.saturating_mul(MINUTE_MS)
}

fn current_window(now_ms: u64) -> Option<BehaviorWindow> {
    let to_ms = align_minute(now_ms);
    BehaviorWindow::new(to_ms.saturating_sub(STANDARD_WINDOW_DURATION_MS), to_ms).ok()
}

/// Publishes the first synthetic tick and attaches the cache handle. Called
/// once per edition after the synthetic storage is seeded.
pub(crate) fn install(state: &mut CollectorState) -> Result<(), String> {
    let Some(window) = current_window(unix_time_ms()) else {
        return Err("demo behavior window could not be aligned".to_owned());
    };
    let identities = resolve_identities(state);
    let cache = DemoBehaviorCache::new(contents(&window, &identities, &[]));
    state.behavior_cache = BehaviorCacheHandle::demo(std::sync::Arc::clone(&cache), RETENTION_DAYS);
    seed_history(state, &identities, unix_time_ms())?;
    let items = cache.snapshot_items();
    seed_active_episodes(state, &identities, &window, &items, unix_time_ms())?;
    tracing::info!(
        behaviors = PLANS.len(),
        episodes = HISTORY.len(),
        "Demo synthetic traffic behaviors initialized"
    );
    Ok(())
}

/// Rolls the demo behavior window forward. Demo traffic never reaches the live
/// scheduler, so this keeps the published window aligned with the ingestion
/// task instead of freezing at startup.
pub(crate) fn refresh(state: &CollectorState) -> Result<(), String> {
    let Some(cache) = state.behavior_cache.demo_cache() else {
        return Ok(());
    };
    let now_ms = unix_time_ms();
    let Some(window) = current_window(now_ms) else {
        return Ok(());
    };
    let identities = resolve_identities(state);
    let previous = cache.snapshot_items();
    let next = contents(&window, &identities, &previous);
    let items = next.items.clone();
    cache.replace(next);
    seed_active_episodes(state, &identities, &window, &items, now_ms)
}

fn contents(
    window: &BehaviorWindow,
    identities: &[DemoIdentity],
    previous: &[BehaviorItem],
) -> DemoBehaviorContents {
    DemoBehaviorContents {
        window: *window,
        coverage: complete_coverage(*window),
        computed_at_ms: window.to_ms(),
        items: build_items(window, identities, previous),
    }
}

fn build_items(
    window: &BehaviorWindow,
    identities: &[DemoIdentity],
    previous: &[BehaviorItem],
) -> Vec<BehaviorItem> {
    let coverage = complete_coverage(*window);
    let to_ms = window.to_ms();
    PLANS
        .iter()
        .filter_map(|plan| {
            let identity = identities.iter().find(|i| i.hostname == plan.hostname)?;
            let group = match plan.group {
                DemoGroup::Device => BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: identity.gateway,
                    device_id: identity.device,
                    scope: BehaviorScope::Internet,
                }),
                DemoGroup::Port { ip, protocol, port } => BehaviorGroupKey::Port(PortGroupKey {
                    gateway_id: identity.gateway,
                    device_id: identity.device,
                    client_ip: CanonicalIp::from(IpAddr::V4(ip)),
                    protocol,
                    client_port: port,
                    scope: BehaviorScope::Internet,
                }),
            };
            let stable_group_id = stable_group_id(&plan.group);
            let active_since = previous
                .iter()
                .find(|item| {
                    item.group == group
                        && item.behavior_id == plan.behavior
                        && item.stable_group_id == stable_group_id
                })
                .and_then(|item| item.active_since_window_end_ms)
                .unwrap_or_else(|| to_ms - plan.active_for_windows * STANDARD_WINDOW_DURATION_MS);
            Some(BehaviorItem {
                behavior_id: plan.behavior,
                rule_version: RULE_VERSION.to_owned(),
                stable_group_id,
                state: plan.state,
                consecutive_hits: plan.consecutive_hits,
                consecutive_misses: 0,
                active_since_window_end_ms: (plan.state == BehaviorLifecycleState::Active)
                    .then_some(active_since),
                last_evaluated_window_end_ms: to_ms,
                window: *window,
                group,
                outcome: SlotOutcome::CompleteHit,
                features: Some(plan.features),
                last_hit_window: Some(*window),
                last_hit_features: Some(plan.features),
                coverage: coverage.clone(),
            })
        })
        .collect()
}

fn stable_group_id(group: &DemoGroup) -> String {
    match group {
        DemoGroup::Device => "device".to_owned(),
        DemoGroup::Port { ip, protocol, port } => format!("port:{ip}:{protocol}:{port}"),
    }
}

fn resolve_identities(state: &CollectorState) -> Vec<DemoIdentity> {
    let Some(traffic) = state.traffic_queries.clone() else {
        return Vec::new();
    };
    let queries = traffic
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(gateway) = queries
        .backend
        .dictionary_id(DictionaryKind::Gateway, DEMO_GATEWAY_ID)
        .map(GatewayId)
    else {
        return Vec::new();
    };
    DEMO_DEVICES
        .iter()
        .filter_map(|device| {
            let id = queries.backend.device_id(DEMO_GATEWAY_ID, &device.mac)?;
            Some(DemoIdentity {
                hostname: device.hostname,
                gateway,
                device: id,
                mac: device.mac,
            })
        })
        .collect()
}

fn seed_history(
    state: &CollectorState,
    identities: &[DemoIdentity],
    now_ms: u64,
) -> Result<(), String> {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let mut inner = state.lock();
    let Storage::Sqlite(ref mut sqlite) = inner.storage else {
        return Ok(());
    };
    for plan in HISTORY {
        let Some(identity) = identities.iter().find(|i| i.hostname == plan.hostname) else {
            continue;
        };
        let started_at_ms = now.saturating_sub(plan.started_ago);
        let ended_at_ms = now.saturating_sub(plan.ended_ago);
        let peak_window = aligned_window_ending_at(ended_at_ms);
        let record = BehaviorEpisodeRecord {
            gateway_id: DEMO_GATEWAY_ID.to_owned(),
            device_mac: identity.mac.to_vec(),
            behavior_id: behavior_id_str(plan.behavior).to_owned(),
            stable_group_id: "device".to_owned(),
            rule_version: RULE_VERSION.to_owned(),
            active_since_window_end_ms: peak_window.to_ms(),
            group_kind: "device".to_owned(),
            client_ip: None,
            protocol: None,
            client_port: None,
            state: "resolved".to_owned(),
            started_at_ms,
            ended_at_ms: Some(ended_at_ms),
            last_evaluated_window_end_ms: ended_at_ms,
            peak_consecutive_hits: plan.peak_hits,
            peak_window_from_ms: peak_window.from_ms(),
            peak_window_to_ms: peak_window.to_ms(),
            peak_evidence_json: serde_json::to_string(&plan.features)
                .unwrap_or_else(|_| "{}".to_owned()),
            updated_at_ms: ended_at_ms,
        };
        sqlite
            .upsert_behavior_episode(&record)
            .map_err(|error| format!("seed demo behavior history: {error}"))?;
    }
    Ok(())
}

fn seed_active_episodes(
    state: &CollectorState,
    identities: &[DemoIdentity],
    window: &BehaviorWindow,
    items: &[BehaviorItem],
    now_ms: u64,
) -> Result<(), String> {
    let now = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let mut inner = state.lock();
    let Storage::Sqlite(ref mut sqlite) = inner.storage else {
        return Ok(());
    };
    for item in items {
        if item.state != BehaviorLifecycleState::Active {
            continue;
        }
        let (gateway_id, device_id) = match item.group {
            BehaviorGroupKey::Device(group) => (group.gateway_id, group.device_id),
            BehaviorGroupKey::Port(group) => (group.gateway_id, group.device_id),
        };
        let Some(identity) = identities
            .iter()
            .find(|i| i.gateway == gateway_id && i.device == device_id)
        else {
            continue;
        };
        let Some(active_since) = item.active_since_window_end_ms else {
            continue;
        };
        let (group_kind, client_ip, protocol, client_port) = match item.group {
            BehaviorGroupKey::Device(_) => ("device".to_owned(), None, None, None),
            BehaviorGroupKey::Port(group) => (
                "port".to_owned(),
                Some(group.client_ip.get().to_string()),
                Some(group.protocol),
                Some(group.client_port),
            ),
        };
        let record = BehaviorEpisodeRecord {
            gateway_id: DEMO_GATEWAY_ID.to_owned(),
            device_mac: identity.mac.to_vec(),
            behavior_id: behavior_id_str(item.behavior_id).to_owned(),
            stable_group_id: item.stable_group_id.clone(),
            rule_version: item.rule_version.clone(),
            active_since_window_end_ms: active_since,
            group_kind,
            client_ip,
            protocol,
            client_port,
            state: "active".to_owned(),
            started_at_ms: active_since.saturating_sub(STANDARD_WINDOW_DURATION_MS),
            ended_at_ms: None,
            last_evaluated_window_end_ms: window.to_ms(),
            peak_consecutive_hits: item.consecutive_hits,
            peak_window_from_ms: item.window.from_ms(),
            peak_window_to_ms: item.window.to_ms(),
            peak_evidence_json: item
                .features
                .as_ref()
                .and_then(|features| serde_json::to_string(features).ok())
                .unwrap_or_else(|| "{}".to_owned()),
            updated_at_ms: now,
        };
        sqlite
            .upsert_behavior_episode(&record)
            .map_err(|error| format!("refresh demo behavior history: {error}"))?;
    }
    Ok(())
}

fn aligned_window_ending_at(end_ms: i64) -> BehaviorWindow {
    let to_ms = (end_ms / MINUTE_MS).saturating_mul(MINUTE_MS);
    BehaviorWindow::new(to_ms.saturating_sub(STANDARD_WINDOW_DURATION_MS), to_ms)
        .unwrap_or_else(|_| BehaviorWindow::new(0, STANDARD_WINDOW_DURATION_MS).expect("valid"))
}

fn behavior_id_str(behavior: BehaviorRuleId) -> &'static str {
    match behavior {
        BehaviorRuleId::MultiPeerUpload => "multi_peer_upload",
        BehaviorRuleId::SustainedUpload => "sustained_upload",
        BehaviorRuleId::SustainedDownload => "sustained_download",
        BehaviorRuleId::SustainedBidirectional => "sustained_bidirectional",
        BehaviorRuleId::DeviceMultiPeerUpload => "device_multi_peer_upload",
    }
}
