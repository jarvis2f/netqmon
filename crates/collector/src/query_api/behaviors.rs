use std::collections::{BTreeSet, HashMap};

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use netqmon_storage::behavior::rules::is_coverage_complete;
use netqmon_storage::behavior::{
    BehaviorBasis, BehaviorCompleteness, BehaviorCoverage, BehaviorDetailLoss,
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorReasonCode, BehaviorRuleId, BehaviorScope,
    BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, DictionaryKind, GatewayId};
use netqmon_storage::query::lock_for_query;
use netqmon_storage::{BehaviorEpisodeQuery, BehaviorEpisodeRecord};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::behavior::cache::{
    AvailabilityState, BehaviorItem, BehaviorSummarySnapshot, ClientBehaviorSnapshot,
    MAX_SUMMARY_ITEMS,
};
use crate::behavior::state_machine::BehaviorLifecycleState;
use crate::{CollectorState, unix_time_ms};

use super::{
    TRAFFIC_BACKEND_UNAVAILABLE, api_error, format_ip, format_mac, storage_error, store, success,
};

const CONTRACT_NAME: &str = "client-behaviors-v1";
const SUMMARY_CONTRACT_NAME: &str = "insights-behaviors-summary-v1";
const CLIENT_HISTORY_CONTRACT_NAME: &str = "client-behaviors-history-v1";
const INSIGHTS_HISTORY_CONTRACT_NAME: &str = "insights-behaviors-history-v1";
const HISTORY_DEFAULT_LIMIT: usize = 50;
const HISTORY_MAX_LIMIT: usize = 100;
const HISTORY_DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const HISTORY_MAX_WINDOW_MS: i64 = 30 * HISTORY_DAY_MS;
const HISTORY_ACTIVE_STALE_MS: i64 = 5 * 60 * 1_000;

/// Rejects every query parameter so callers cannot attempt ad-hoc window or
/// scope scans through the read-only in-memory behavior cache endpoint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientBehaviorsQuery {}

/// Rejects every query parameter on `/internal/insights/behaviors`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InsightsBehaviorsQuery {}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct BehaviorWindowBounds {
    from_ms: i64,
    to_ms: i64,
}

impl From<BehaviorWindow> for BehaviorWindowBounds {
    fn from(window: BehaviorWindow) -> Self {
        Self {
            from_ms: window.from_ms(),
            to_ms: window.to_ms(),
        }
    }
}

/// `#44`-aligned coverage payload for `contribution_minute` behavior analysis.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Eq, PartialEq, Serialize)]
struct BehaviorCoveragePayload {
    basis: BehaviorBasis,
    requested: Option<BehaviorWindowBounds>,
    effective: Option<BehaviorWindowBounds>,
    retained_from: Option<i64>,
    retention_clipped: bool,
    confirmed_from: Option<i64>,
    history_unconfirmed: bool,
    complete: bool,
    scan_partial: bool,
    detail_loss: BehaviorDetailLoss,
    completeness: BehaviorCompleteness,
    reason_codes: BTreeSet<BehaviorReasonCode>,
}

impl BehaviorCoveragePayload {
    fn unavailable(reason: Option<BehaviorReasonCode>) -> Self {
        let mut reason_codes = BTreeSet::new();
        if let Some(reason) = reason {
            reason_codes.insert(reason);
        }
        Self {
            basis: BehaviorBasis::ContributionMinute,
            requested: None,
            effective: None,
            retained_from: None,
            retention_clipped: false,
            confirmed_from: None,
            history_unconfirmed: true,
            complete: false,
            scan_partial: false,
            detail_loss: BehaviorDetailLoss::default(),
            completeness: BehaviorCompleteness::Unavailable,
            reason_codes,
        }
    }

    fn from_coverage(coverage: &BehaviorCoverage, stale: bool) -> Self {
        let completeness = if stale {
            BehaviorCompleteness::Stale
        } else {
            coverage.completeness
        };
        let confirmed_from = coverage
            .detail_loss
            .known
            .then_some(coverage.detail_loss.since_ms)
            .flatten();
        let complete = !stale && is_coverage_complete(coverage);
        Self {
            basis: coverage.basis,
            requested: Some(BehaviorWindowBounds {
                from_ms: coverage.requested_from_ms,
                to_ms: coverage.requested_to_ms,
            }),
            effective: Some(BehaviorWindowBounds {
                from_ms: coverage.effective_from_ms,
                to_ms: coverage.effective_to_ms,
            }),
            retained_from: coverage.retained_from_ms,
            retention_clipped: coverage.retention_clipped,
            confirmed_from,
            history_unconfirmed: coverage.history_unconfirmed,
            complete,
            scan_partial: coverage.scan_partial,
            detail_loss: coverage.detail_loss,
            completeness,
            reason_codes: coverage.reason_codes.clone(),
        }
    }

    fn from_snapshot(snapshot: &ClientBehaviorSnapshot) -> Self {
        Self::from_optional(snapshot.coverage.as_ref(), snapshot.availability_state)
    }

    fn from_optional(
        coverage: Option<&BehaviorCoverage>,
        availability_state: AvailabilityState,
    ) -> Self {
        if let Some(coverage) = coverage {
            return Self::from_coverage(coverage, false);
        }
        let reason = match availability_state {
            AvailabilityState::UnsupportedBackend => Some(BehaviorReasonCode::UnsupportedBackend),
            AvailabilityState::NotReady => Some(BehaviorReasonCode::NotReady),
            AvailabilityState::Disabled | AvailabilityState::Ready => None,
        };
        Self::unavailable(reason)
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct BehaviorItemPayload {
    behavior_id: BehaviorRuleId,
    state: BehaviorLifecycleState,
    rule_version: String,
    stable_group_id: String,
    group: BehaviorGroupKey,
    window: BehaviorWindowBounds,
    consecutive_hits: u64,
    consecutive_misses: u64,
    active_since_window_end_ms: Option<i64>,
    last_evaluated_window_end_ms: i64,
    evidence: Option<BehaviorFeatureSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_hit_window: Option<BehaviorWindowBounds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_hit_evidence: Option<BehaviorFeatureSummary>,
    coverage: BehaviorCoveragePayload,
}

impl From<BehaviorItem> for BehaviorItemPayload {
    fn from(item: BehaviorItem) -> Self {
        let stale = item.state == BehaviorLifecycleState::Stale;
        Self {
            behavior_id: item.behavior_id,
            state: item.state,
            rule_version: item.rule_version,
            stable_group_id: item.stable_group_id,
            group: item.group,
            window: item.window.into(),
            consecutive_hits: item.consecutive_hits,
            consecutive_misses: item.consecutive_misses,
            active_since_window_end_ms: item.active_since_window_end_ms,
            last_evaluated_window_end_ms: item.last_evaluated_window_end_ms,
            evidence: item.features,
            last_hit_window: item.last_hit_window.map(Into::into),
            last_hit_evidence: item.last_hit_features,
            coverage: BehaviorCoveragePayload::from_coverage(&item.coverage, stale),
        }
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct ClientBehaviorsData {
    contract: &'static str,
    availability_state: AvailabilityState,
    scope: BehaviorScope,
    window: Option<BehaviorWindowBounds>,
    computed_at_ms: Option<i64>,
    coverage: BehaviorCoveragePayload,
    truncated: bool,
    items: Vec<BehaviorItemPayload>,
}

impl ClientBehaviorsData {
    fn from_snapshot(snapshot: ClientBehaviorSnapshot) -> Self {
        let coverage = BehaviorCoveragePayload::from_snapshot(&snapshot);
        Self {
            contract: CONTRACT_NAME,
            availability_state: snapshot.availability_state,
            scope: BehaviorScope::Internet,
            window: snapshot.window.map(Into::into),
            computed_at_ms: snapshot.computed_at_ms,
            coverage,
            truncated: snapshot.truncated,
            items: snapshot.items.into_iter().map(Into::into).collect(),
        }
    }

    fn unsupported_backend() -> Self {
        Self {
            contract: CONTRACT_NAME,
            availability_state: AvailabilityState::UnsupportedBackend,
            scope: BehaviorScope::Internet,
            window: None,
            computed_at_ms: None,
            coverage: BehaviorCoveragePayload::unavailable(Some(
                BehaviorReasonCode::UnsupportedBackend,
            )),
            truncated: false,
            items: Vec::new(),
        }
    }

    fn disabled() -> Self {
        Self {
            contract: CONTRACT_NAME,
            availability_state: AvailabilityState::Disabled,
            scope: BehaviorScope::Internet,
            window: None,
            computed_at_ms: None,
            coverage: BehaviorCoveragePayload::unavailable(None),
            truncated: false,
            items: Vec::new(),
        }
    }
}

pub(super) async fn client_behaviors(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
    query: Result<Query<ClientBehaviorsQuery>, QueryRejection>,
) -> Response {
    if let Err(error) = query {
        return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
    }
    let Ok(id) = id.parse::<i64>() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client id must be an integer",
        );
    };
    if id <= 0 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client id must be positive",
        );
    }

    // ClickHouse panic guard: branch on backend BEFORE ever touching SQLite.
    if state.behavior_cache.is_unsupported_backend() {
        return success(ClientBehaviorsData::unsupported_backend(), None, None);
    }

    let is_clickhouse = {
        let inner = state.query();
        inner.storage.clickhouse_storage().is_some()
    };
    if is_clickhouse {
        // Never call `sqlite_connection()` on this backend. Disabled means no
        // identity read and no behavior read at all.
        if state.behavior_cache.is_disabled() {
            return success(ClientBehaviorsData::disabled(), None, None);
        }
        let client = {
            let query = state.query();
            let Some(clickhouse) = query.storage.clickhouse_storage() else {
                return success(ClientBehaviorsData::unsupported_backend(), None, None);
            };
            match clickhouse.behavior_clients(&[id]) {
                Ok(clients) => clients.into_iter().next(),
                Err(error) => return storage_error(error),
            }
        };
        let Some(client) = client else {
            return api_error(StatusCode::NOT_FOUND, "not_found", "client was not found");
        };
        let gateway_id = GatewayId(netqmon_storage::clickhouse::behavior_gateway_id(
            &client.gateway_id,
        ));
        let device_id = DeviceId(netqmon_storage::clickhouse::behavior_device_id(&client.mac));
        let snapshot = state
            .behavior_cache
            .snapshot_for_client(Some(gateway_id), device_id);
        return success(ClientBehaviorsData::from_snapshot(snapshot), None, None);
    }

    let (gateway_id, mac) = {
        let inner = state.query();
        if inner.storage.clickhouse_storage().is_some() {
            return success(ClientBehaviorsData::unsupported_backend(), None, None);
        }
        let Some(connection) = inner.storage.sqlite_connection() else {
            return success(ClientBehaviorsData::unsupported_backend(), None, None);
        };
        match store::device_identity(connection, id) {
            Ok(Some(identity)) => identity,
            Ok(None) => {
                return api_error(StatusCode::NOT_FOUND, "not_found", "client was not found");
            }
            Err(error) => return store::respond(Err(error)),
        }
    };

    if state.behavior_cache.is_disabled() {
        return success(ClientBehaviorsData::disabled(), None, None);
    }

    let Some(traffic_queries) = &state.traffic_queries else {
        return storage_error(TRAFFIC_BACKEND_UNAVAILABLE);
    };
    let traffic_identity = match lock_for_query(traffic_queries) {
        Ok(queries) => {
            let traffic_gateway_id = queries
                .backend
                .dictionary_id(DictionaryKind::Gateway, &gateway_id)
                .map(GatewayId);
            let traffic_device_id = queries.backend.device_id(&gateway_id, &mac);
            traffic_gateway_id.zip(traffic_device_id)
        }
        Err(error) => return store::respond(Err(error.into())),
    };

    let snapshot = match traffic_identity {
        Some((traffic_gateway_id, traffic_device_id)) => state
            .behavior_cache
            .snapshot_for_client(Some(traffic_gateway_id), traffic_device_id),
        None => state.behavior_cache.snapshot_for_untracked_client(),
    };
    success(ClientBehaviorsData::from_snapshot(snapshot), None, None)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct BehaviorSummaryClient {
    id: i64,
    name: String,
    mac: Option<String>,
    ip: Option<String>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct InsightsBehaviorSummaryItemPayload {
    client: BehaviorSummaryClient,
    #[serde(flatten)]
    behavior: BehaviorItemPayload,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct InsightsBehaviorsSummaryData {
    contract: &'static str,
    availability_state: AvailabilityState,
    scope: BehaviorScope,
    window: Option<BehaviorWindowBounds>,
    computed_at_ms: Option<i64>,
    coverage: BehaviorCoveragePayload,
    active_count: usize,
    truncated: bool,
    items: Vec<InsightsBehaviorSummaryItemPayload>,
}

impl InsightsBehaviorsSummaryData {
    fn from_resolved(
        snapshot: &BehaviorSummarySnapshot,
        items: Vec<InsightsBehaviorSummaryItemPayload>,
        active_count: usize,
        truncated: bool,
    ) -> Self {
        Self {
            contract: SUMMARY_CONTRACT_NAME,
            availability_state: snapshot.availability_state,
            scope: BehaviorScope::Internet,
            window: snapshot.window.map(Into::into),
            computed_at_ms: snapshot.computed_at_ms,
            coverage: BehaviorCoveragePayload::from_optional(
                snapshot.coverage.as_ref(),
                snapshot.availability_state,
            ),
            active_count,
            truncated,
            items,
        }
    }

    fn unsupported_backend() -> Self {
        Self {
            contract: SUMMARY_CONTRACT_NAME,
            availability_state: AvailabilityState::UnsupportedBackend,
            scope: BehaviorScope::Internet,
            window: None,
            computed_at_ms: None,
            coverage: BehaviorCoveragePayload::unavailable(Some(
                BehaviorReasonCode::UnsupportedBackend,
            )),
            active_count: 0,
            truncated: false,
            items: Vec::new(),
        }
    }

    fn disabled() -> Self {
        Self {
            contract: SUMMARY_CONTRACT_NAME,
            availability_state: AvailabilityState::Disabled,
            scope: BehaviorScope::Internet,
            window: None,
            computed_at_ms: None,
            coverage: BehaviorCoveragePayload::unavailable(None),
            active_count: 0,
            truncated: false,
            items: Vec::new(),
        }
    }
}

fn item_device(item: &BehaviorItem) -> (GatewayId, DeviceId) {
    match item.group {
        BehaviorGroupKey::Device(d) => (d.gateway_id, d.device_id),
        BehaviorGroupKey::Port(p) => (p.gateway_id, p.device_id),
    }
}

fn resolve_engine_summary_identities(
    queries: &store::StoreQueries,
    unique_devices: &BTreeSet<(GatewayId, DeviceId)>,
) -> HashMap<(GatewayId, DeviceId), (String, Vec<u8>)> {
    let mut resolved = HashMap::with_capacity(unique_devices.len());
    for &(gw_id, dev_id) in unique_devices {
        if dev_id == DeviceId::UNIDENTIFIED {
            continue;
        }
        let Some((gateway_str, mac)) = queries.backend.device_identity(dev_id) else {
            continue;
        };
        if queries
            .backend
            .dictionary_id(DictionaryKind::Gateway, gateway_str)
            != Some(gw_id.0)
        {
            continue;
        }
        resolved.insert((gw_id, dev_id), (gateway_str.to_owned(), mac.to_vec()));
    }
    resolved
}

fn resolve_sqlite_summary_clients(
    connection: &rusqlite::Connection,
    engine_identities: &HashMap<(GatewayId, DeviceId), (String, Vec<u8>)>,
) -> Result<HashMap<(GatewayId, DeviceId), BehaviorSummaryClient>, rusqlite::Error> {
    let mut stmt = connection.prepare(
        "SELECT d.id,
                COALESCE(NULLIF(TRIM(d.display_name), ''), NULLIF(TRIM(d.hostname), ''), ''),
                d.mac,
                (SELECT ip FROM device_addresses
                 WHERE device_addresses.device_id = d.id
                 ORDER BY last_seen DESC, ip_version ASC LIMIT 1)
         FROM devices d
         WHERE d.gateway_id = ?1 AND d.mac = ?2",
    )?;
    let mut resolved = HashMap::with_capacity(engine_identities.len());
    for (device_key, (gateway_str, mac)) in engine_identities {
        let client = stmt
            .query_row(params![gateway_str, mac.as_slice()], |row| {
                let client_id: i64 = row.get(0)?;
                let raw_name: String = row.get(1)?;
                let mac_bytes: Vec<u8> = row.get(2)?;
                let ip_bytes: Option<Vec<u8>> = row.get(3)?;
                let mac_text = (!mac_bytes.is_empty()).then(|| format_mac(&mac_bytes));
                let name = if !raw_name.is_empty() {
                    raw_name
                } else if let Some(mac_label) = &mac_text {
                    mac_label.clone()
                } else {
                    format!("Client #{client_id}")
                };
                Ok(BehaviorSummaryClient {
                    id: client_id,
                    name,
                    mac: mac_text,
                    ip: ip_bytes.as_deref().map(format_ip),
                })
            })
            .optional()?;
        if let Some(client) = client {
            resolved.insert(*device_key, client);
        }
    }
    Ok(resolved)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn insights_behaviors(
    State(state): State<CollectorState>,
    query: Result<Query<InsightsBehaviorsQuery>, QueryRejection>,
) -> Response {
    if let Err(error) = query {
        return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
    }

    // ClickHouse panic guard: branch on backend BEFORE ever touching SQLite.
    if state.behavior_cache.is_unsupported_backend() {
        return success(
            InsightsBehaviorsSummaryData::unsupported_backend(),
            None,
            None,
        );
    }

    if state.behavior_cache.is_disabled() {
        return success(InsightsBehaviorsSummaryData::disabled(), None, None);
    }

    let is_clickhouse = {
        let inner = state.query();
        inner.storage.clickhouse_storage().is_some()
    };
    if !is_clickhouse {
        let inner = state.query();
        if inner.storage.sqlite_connection().is_none() {
            return success(
                InsightsBehaviorsSummaryData::unsupported_backend(),
                None,
                None,
            );
        }
    }

    let mut snapshot = state.behavior_cache.snapshot_summary_candidates();
    if snapshot.availability_state != AvailabilityState::Ready || snapshot.items.is_empty() {
        return success(
            InsightsBehaviorsSummaryData::from_resolved(&snapshot, Vec::new(), 0, false),
            None,
            None,
        );
    }

    let unique_devices: BTreeSet<(GatewayId, DeviceId)> =
        snapshot.items.iter().map(item_device).collect();

    let resolved_clients = if is_clickhouse {
        // Resolve identity strictly through committed ClickHouse rows. A known
        // device id that is not in `unique_devices` (another gateway, or an
        // unidentified feed entry) is skipped instead of guessed.
        let device_ids = unique_devices
            .iter()
            .map(|(_, device)| i64::try_from(device.0).unwrap_or(i64::MAX))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let clients = {
            let query = state.query();
            let Some(clickhouse) = query.storage.clickhouse_storage() else {
                return success(
                    InsightsBehaviorsSummaryData::unsupported_backend(),
                    None,
                    None,
                );
            };
            match clickhouse.behavior_clients(&device_ids) {
                Ok(clients) => clients,
                Err(error) => return storage_error(error),
            }
        };
        clients
            .into_iter()
            .filter_map(|client| {
                let key = (
                    GatewayId(netqmon_storage::clickhouse::behavior_gateway_id(
                        &client.gateway_id,
                    )),
                    DeviceId(netqmon_storage::clickhouse::behavior_device_id(&client.mac)),
                );
                if !unique_devices.contains(&key) {
                    return None;
                }
                let mac = (!client.mac.is_empty()).then(|| format_mac(&client.mac));
                Some((
                    key,
                    BehaviorSummaryClient {
                        id: client.id,
                        name: client.name,
                        mac,
                        ip: client.ip,
                    },
                ))
            })
            .collect::<HashMap<_, _>>()
    } else {
        let Some(traffic_queries) = &state.traffic_queries else {
            return storage_error(TRAFFIC_BACKEND_UNAVAILABLE);
        };
        let engine_identities = match lock_for_query(traffic_queries) {
            Ok(queries) => resolve_engine_summary_identities(&queries, &unique_devices),
            Err(error) => return store::respond(Err(error.into())),
        };
        let inner = state.query();
        let Some(connection) = inner.storage.sqlite_connection() else {
            return success(
                InsightsBehaviorsSummaryData::unsupported_backend(),
                None,
                None,
            );
        };
        match resolve_sqlite_summary_clients(connection, &engine_identities) {
            Ok(resolved) => resolved,
            Err(error) => return storage_error(error),
        }
    };

    let mut items = Vec::with_capacity(MAX_SUMMARY_ITEMS);
    let mut active_count = 0_usize;
    let mut truncated = false;
    for item in std::mem::take(&mut snapshot.items) {
        let device_key = item_device(&item);
        let Some(mut client) = resolved_clients.get(&device_key).cloned() else {
            continue;
        };
        if client.ip.is_none()
            && let BehaviorGroupKey::Port(port_group) = item.group
        {
            client.ip = Some(port_group.client_ip.get().to_string());
        }
        if item.state == BehaviorLifecycleState::Active {
            active_count += 1;
        }
        if items.len() < MAX_SUMMARY_ITEMS {
            items.push(InsightsBehaviorSummaryItemPayload {
                client,
                behavior: item.into(),
            });
        } else {
            truncated = true;
        }
    }

    success(
        InsightsBehaviorsSummaryData::from_resolved(&snapshot, items, active_count, truncated),
        None,
        None,
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BehaviorHistoryQuery {
    window: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    behavior_id: Option<String>,
    limit: Option<usize>,
}

struct ParsedHistoryParams {
    from_ms: i64,
    to_ms: i64,
    behavior_id: Option<String>,
    limit: usize,
}

fn parse_history_params(
    query: Result<Query<BehaviorHistoryQuery>, QueryRejection>,
    now_ms: i64,
) -> Result<ParsedHistoryParams, Box<Response>> {
    let Query(params) = query.map_err(|error| {
        Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            &error.body_text(),
        ))
    })?;
    let limit = params.limit.unwrap_or(HISTORY_DEFAULT_LIMIT);
    if limit == 0 || limit > HISTORY_MAX_LIMIT {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_limit",
            "limit must be between 1 and 100",
        )));
    }
    if let Some(ref behavior_id) = params.behavior_id
        && !matches!(
            behavior_id.as_str(),
            "multi_peer_upload"
                | "sustained_upload"
                | "sustained_download"
                | "sustained_bidirectional"
                | "device_multi_peer_upload"
        )
    {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_behavior_id",
            "behavior_id must be multi_peer_upload, sustained_upload, sustained_download, sustained_bidirectional, or device_multi_peer_upload",
        )));
    }
    let has_bounds = params.from.is_some() || params.to.is_some();
    if params.window.is_some() && has_bounds {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "window cannot be combined with from/to",
        )));
    }
    let (from_ms, to_ms) = if has_bounds {
        let (Some(from_ms), Some(to_ms)) = (params.from, params.to) else {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_window",
                "from and to must both be provided",
            )));
        };
        if from_ms < 0 || from_ms >= to_ms || to_ms.saturating_sub(from_ms) > HISTORY_MAX_WINDOW_MS
        {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_window",
                "window must satisfy 0 <= from < to and span at most 30 days",
            )));
        }
        (from_ms, to_ms)
    } else {
        let duration_ms = match params.window.as_deref().unwrap_or("24h") {
            "24h" => HISTORY_DAY_MS,
            "7d" => 7 * HISTORY_DAY_MS,
            "30d" => 30 * HISTORY_DAY_MS,
            _ => {
                return Err(Box::new(api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_window",
                    "window must be one of 24h, 7d, or 30d",
                )));
            }
        };
        (now_ms.saturating_sub(duration_ms).max(0), now_ms.max(1))
    };
    Ok(ParsedHistoryParams {
        from_ms,
        to_ms,
        behavior_id: params.behavior_id,
        limit,
    })
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct BehaviorEpisodeGroupPayload {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_port: Option<u16>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct BehaviorEpisodePayload {
    behavior_id: String,
    state: String,
    rule_version: String,
    stable_group_id: String,
    group: BehaviorEpisodeGroupPayload,
    started_at_ms: i64,
    ended_at_ms: Option<i64>,
    active_since_window_end_ms: i64,
    last_evaluated_window_end_ms: i64,
    peak_consecutive_hits: u64,
    peak_window: BehaviorWindowBounds,
    peak_evidence: Option<BehaviorFeatureSummary>,
}

impl BehaviorEpisodePayload {
    fn from_record(record: BehaviorEpisodeRecord, now_ms: i64) -> Self {
        let (state, ended_at_ms) = if record.state == "active"
            && now_ms.saturating_sub(record.last_evaluated_window_end_ms) > HISTORY_ACTIVE_STALE_MS
        {
            (
                "stale".to_owned(),
                record
                    .ended_at_ms
                    .or(Some(record.last_evaluated_window_end_ms)),
            )
        } else {
            (record.state, record.ended_at_ms)
        };
        let peak_evidence =
            serde_json::from_str::<BehaviorFeatureSummary>(&record.peak_evidence_json).ok();
        Self {
            behavior_id: record.behavior_id,
            state,
            rule_version: record.rule_version,
            stable_group_id: record.stable_group_id,
            group: BehaviorEpisodeGroupPayload {
                kind: record.group_kind,
                client_ip: record.client_ip,
                protocol: record.protocol,
                client_port: record.client_port,
            },
            started_at_ms: record.started_at_ms,
            ended_at_ms,
            active_since_window_end_ms: record.active_since_window_end_ms,
            last_evaluated_window_end_ms: record.last_evaluated_window_end_ms,
            peak_consecutive_hits: record.peak_consecutive_hits,
            peak_window: BehaviorWindowBounds {
                from_ms: record.peak_window_from_ms,
                to_ms: record.peak_window_to_ms,
            },
            peak_evidence,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct ClientBehaviorHistoryData {
    contract: &'static str,
    availability_state: AvailabilityState,
    scope: BehaviorScope,
    window: Option<BehaviorWindowBounds>,
    retention_days: u32,
    truncated: bool,
    items: Vec<BehaviorEpisodePayload>,
}

impl ClientBehaviorHistoryData {
    fn inactive(availability_state: AvailabilityState, retention_days: u32) -> Self {
        Self {
            contract: CLIENT_HISTORY_CONTRACT_NAME,
            availability_state,
            scope: BehaviorScope::Internet,
            window: None,
            retention_days,
            truncated: false,
            items: Vec::new(),
        }
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct InsightsBehaviorHistoryItemPayload {
    client: BehaviorSummaryClient,
    #[serde(flatten)]
    episode: BehaviorEpisodePayload,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct InsightsBehaviorHistoryData {
    contract: &'static str,
    availability_state: AvailabilityState,
    scope: BehaviorScope,
    window: Option<BehaviorWindowBounds>,
    retention_days: u32,
    truncated: bool,
    items: Vec<InsightsBehaviorHistoryItemPayload>,
}

impl InsightsBehaviorHistoryData {
    fn inactive(availability_state: AvailabilityState, retention_days: u32) -> Self {
        Self {
            contract: INSIGHTS_HISTORY_CONTRACT_NAME,
            availability_state,
            scope: BehaviorScope::Internet,
            window: None,
            retention_days,
            truncated: false,
            items: Vec::new(),
        }
    }
}

fn resolve_sqlite_history_clients(
    connection: &rusqlite::Connection,
    keys: &BTreeSet<(String, Vec<u8>)>,
) -> Result<HashMap<(String, Vec<u8>), BehaviorSummaryClient>, rusqlite::Error> {
    let mut stmt = connection.prepare(
        "SELECT d.id,
                COALESCE(NULLIF(TRIM(d.display_name), ''), NULLIF(TRIM(d.hostname), ''), ''),
                d.mac,
                (SELECT ip FROM device_addresses
                 WHERE device_addresses.device_id = d.id
                 ORDER BY last_seen DESC, ip_version ASC LIMIT 1)
         FROM devices d
         WHERE d.gateway_id = ?1 AND d.mac = ?2",
    )?;
    let mut resolved = HashMap::with_capacity(keys.len());
    for (gateway_id, mac) in keys {
        let client = stmt
            .query_row(params![gateway_id, mac.as_slice()], |row| {
                let client_id: i64 = row.get(0)?;
                let raw_name: String = row.get(1)?;
                let mac_bytes: Vec<u8> = row.get(2)?;
                let ip_bytes: Option<Vec<u8>> = row.get(3)?;
                let mac_text = (!mac_bytes.is_empty()).then(|| format_mac(&mac_bytes));
                let name = if !raw_name.is_empty() {
                    raw_name
                } else if let Some(mac_label) = &mac_text {
                    mac_label.clone()
                } else {
                    format!("Client #{client_id}")
                };
                Ok(BehaviorSummaryClient {
                    id: client_id,
                    name,
                    mac: mac_text,
                    ip: ip_bytes.as_deref().map(format_ip),
                })
            })
            .optional()?;
        if let Some(client) = client {
            resolved.insert((gateway_id.clone(), mac.clone()), client);
        }
    }
    Ok(resolved)
}

#[allow(clippy::too_many_lines)]
pub(super) async fn client_behavior_history(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
    query: Result<Query<BehaviorHistoryQuery>, QueryRejection>,
) -> Response {
    let now_ms = i64::try_from(unix_time_ms()).unwrap_or(i64::MAX);
    let params = match parse_history_params(query, now_ms) {
        Ok(params) => params,
        Err(response) => return *response,
    };
    let Ok(id) = id.parse::<i64>() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client id must be an integer",
        );
    };
    if id <= 0 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_id",
            "client id must be positive",
        );
    }

    let retention_days = state.behavior_cache.history_retention_days();
    if state.behavior_cache.is_unsupported_backend() {
        return success(
            ClientBehaviorHistoryData::inactive(
                AvailabilityState::UnsupportedBackend,
                retention_days,
            ),
            None,
            None,
        );
    }
    if state.behavior_cache.is_disabled() {
        return success(
            ClientBehaviorHistoryData::inactive(AvailabilityState::Disabled, retention_days),
            None,
            None,
        );
    }

    let (gateway_id, device_mac) = {
        let inner = state.query();
        if let Some(clickhouse) = inner.storage.clickhouse_storage() {
            match clickhouse.behavior_clients(&[id]) {
                Ok(clients) => match clients.into_iter().next() {
                    Some(client) => (client.gateway_id, client.mac),
                    None => {
                        return api_error(
                            StatusCode::NOT_FOUND,
                            "not_found",
                            "client was not found",
                        );
                    }
                },
                Err(error) => return storage_error(error),
            }
        } else {
            let Some(connection) = inner.storage.sqlite_connection() else {
                return success(
                    ClientBehaviorHistoryData::inactive(
                        AvailabilityState::UnsupportedBackend,
                        retention_days,
                    ),
                    None,
                    None,
                );
            };
            match store::device_identity(connection, id) {
                Ok(Some(identity)) => identity,
                Ok(None) => {
                    return api_error(StatusCode::NOT_FOUND, "not_found", "client was not found");
                }
                Err(error) => return store::respond(Err(error)),
            }
        }
    };

    let episode_query = BehaviorEpisodeQuery {
        from_ms: params.from_ms,
        to_ms: params.to_ms,
        gateway_id: Some(gateway_id),
        device_mac: Some(device_mac),
        behavior_id: params.behavior_id,
        limit: params.limit + 1,
    };
    let mut records = {
        let inner = state.query();
        match inner.storage.query_behavior_episodes(&episode_query) {
            Ok(records) => records,
            Err(error) => return storage_error(error),
        }
    };
    let truncated = records.len() > params.limit;
    records.truncate(params.limit);
    let items = records
        .into_iter()
        .map(|record| BehaviorEpisodePayload::from_record(record, now_ms))
        .collect();
    success(
        ClientBehaviorHistoryData {
            contract: CLIENT_HISTORY_CONTRACT_NAME,
            availability_state: AvailabilityState::Ready,
            scope: BehaviorScope::Internet,
            window: Some(BehaviorWindowBounds {
                from_ms: params.from_ms,
                to_ms: params.to_ms,
            }),
            retention_days,
            truncated,
            items,
        },
        None,
        None,
    )
}

#[allow(clippy::too_many_lines)]
pub(super) async fn insights_behavior_history(
    State(state): State<CollectorState>,
    query: Result<Query<BehaviorHistoryQuery>, QueryRejection>,
) -> Response {
    let now_ms = i64::try_from(unix_time_ms()).unwrap_or(i64::MAX);
    let params = match parse_history_params(query, now_ms) {
        Ok(params) => params,
        Err(response) => return *response,
    };
    let retention_days = state.behavior_cache.history_retention_days();
    if state.behavior_cache.is_unsupported_backend() {
        return success(
            InsightsBehaviorHistoryData::inactive(
                AvailabilityState::UnsupportedBackend,
                retention_days,
            ),
            None,
            None,
        );
    }
    if state.behavior_cache.is_disabled() {
        return success(
            InsightsBehaviorHistoryData::inactive(AvailabilityState::Disabled, retention_days),
            None,
            None,
        );
    }

    let episode_query = BehaviorEpisodeQuery {
        from_ms: params.from_ms,
        to_ms: params.to_ms,
        gateway_id: None,
        device_mac: None,
        behavior_id: params.behavior_id,
        limit: params.limit + 1,
    };
    let (records, resolved_clients) = {
        let inner = state.query();
        let records = match inner.storage.query_behavior_episodes(&episode_query) {
            Ok(records) => records,
            Err(error) => return storage_error(error),
        };
        if records.is_empty() {
            (records, HashMap::new())
        } else if let Some(clickhouse) = inner.storage.clickhouse_storage() {
            let device_ids: Vec<i64> = records
                .iter()
                .map(|r| {
                    i64::try_from(netqmon_storage::clickhouse::behavior_device_id(
                        &r.device_mac,
                    ))
                    .unwrap_or(i64::MAX)
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let clients = match clickhouse.behavior_clients(&device_ids) {
                Ok(clients) => clients,
                Err(error) => return storage_error(error),
            };
            let map = clients
                .into_iter()
                .map(|client| {
                    let mac_text = (!client.mac.is_empty()).then(|| format_mac(&client.mac));
                    (
                        (client.gateway_id, client.mac),
                        BehaviorSummaryClient {
                            id: client.id,
                            name: client.name,
                            mac: mac_text,
                            ip: client.ip,
                        },
                    )
                })
                .collect();
            (records, map)
        } else {
            let Some(connection) = inner.storage.sqlite_connection() else {
                return success(
                    InsightsBehaviorHistoryData::inactive(
                        AvailabilityState::UnsupportedBackend,
                        retention_days,
                    ),
                    None,
                    None,
                );
            };
            let unique_keys: BTreeSet<(String, Vec<u8>)> = records
                .iter()
                .map(|r| (r.gateway_id.clone(), r.device_mac.clone()))
                .collect();
            let map = match resolve_sqlite_history_clients(connection, &unique_keys) {
                Ok(map) => map,
                Err(error) => return storage_error(error),
            };
            (records, map)
        }
    };

    let mut items = Vec::with_capacity(params.limit);
    let mut truncated = false;
    for record in records {
        let Some(mut client) = resolved_clients
            .get(&(record.gateway_id.clone(), record.device_mac.clone()))
            .cloned()
        else {
            continue;
        };
        if client.ip.is_none()
            && let Some(ip) = &record.client_ip
        {
            client.ip = Some(ip.clone());
        }
        if items.len() < params.limit {
            items.push(InsightsBehaviorHistoryItemPayload {
                client,
                episode: BehaviorEpisodePayload::from_record(record, now_ms),
            });
        } else {
            truncated = true;
            break;
        }
    }

    success(
        InsightsBehaviorHistoryData {
            contract: INSIGHTS_HISTORY_CONTRACT_NAME,
            availability_state: AvailabilityState::Ready,
            scope: BehaviorScope::Internet,
            window: Some(BehaviorWindowBounds {
                from_ms: params.from_ms,
                to_ms: params.to_ms,
            }),
            retention_days,
            truncated,
            items,
        },
        None,
        None,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode, header};
    use netqmon_geo::{DEFAULT_GEO_DIRECTORY, DisabledGeoProvider};
    use netqmon_protocol::PROTOCOL_VERSION;
    use netqmon_protocol::v1::{
        Direction, EnrollRequest, FlowDelta, FlowLifecycle, FlowScope, NatType, PathType,
        TelemetryBatch,
    };
    use netqmon_storage::behavior::rules::{
        BehaviorEvaluationOutput, DEFAULT_RULE_VERSION, complete_coverage,
    };
    use netqmon_storage::behavior::{
        BehaviorCompleteness, BehaviorFeatureSummary, BehaviorGroupKey, BehaviorJsonlRecord,
        BehaviorReasonCode, BehaviorRuleHit, BehaviorRuleId, BehaviorScope, BehaviorWindow,
        CanonicalIp, DeviceGroupKey, PortGroupKey,
    };
    use netqmon_storage::engine::{DeviceId, DictionaryKind, GatewayId};
    use netqmon_storage::{ClickHouseConfig, ClickHouseStorage, Storage, to_hex};
    use serde_json::{Value, json};
    use tempfile::tempdir;
    use tower::ServiceExt;

    use crate::behavior::BehaviorConfig;
    use crate::behavior::cache::{BehaviorCache, MAX_CLIENT_ITEMS, MAX_SUMMARY_ITEMS};
    use crate::behavior::metrics::BehaviorMetricsSnapshot;
    use crate::behavior::scheduler::{BehaviorTickEvaluation, BehaviorTickSink, WindowEvaluation};
    use crate::classifier::ClassifierHandle;
    use crate::device_identification::DeviceIdentifier;
    use crate::icons::IconCacheConfig;
    use crate::policy::PolicyService;
    use crate::ui::auth::SESSION_COOKIE;
    use crate::ui::session::{SessionPayload, seal};
    use crate::{BatchDisposition, CollectorState, hash_token, internal_router, ui, unix_time_ms};

    const TEST_ENROLLMENT_TOKEN: &str = "tb31-test-enrollment-token";
    const TEST_SESSION_SECRET: &str = "01234567890123456789012345678901";
    const MINUTE: i64 = 60_000;
    const BASE_FROM: i64 = 864_000_000;
    const BASE_TO: i64 = BASE_FROM + 10 * MINUTE;
    const CH_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x21];

    fn ch_device_id() -> i64 {
        i64::try_from(netqmon_storage::clickhouse::behavior_device_id(&CH_MAC)).unwrap()
    }

    fn ch_gateway_id() -> GatewayId {
        GatewayId(netqmon_storage::clickhouse::behavior_gateway_id("gw-alpha"))
    }

    fn requested_ids(sql: &str) -> Vec<i64> {
        let Some(start) = sql.find("id IN (") else {
            return Vec::new();
        };
        let rest = &sql[start + "id IN (".len()..];
        let Some(end) = rest.find(')') else {
            return Vec::new();
        };
        rest[..end]
            .split(',')
            .filter_map(|value| value.trim().parse().ok())
            .collect()
    }

    async fn send(
        app: &Router,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, Value, usize) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let len = bytes.len();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, body, len)
    }

    fn issue_ui_cookie(state: &CollectorState) -> String {
        let now = unix_time_ms();
        let expires_at_ms = now + 60 * 60 * 1000;
        {
            let mut inner = state.lock();
            assert!(
                inner
                    .storage
                    .create_admin("admin-1", "admin", "unused-test-hash", now)
                    .unwrap()
            );
            inner
                .storage
                .create_session("admin-1", &hash_token("tok-1"), now, expires_at_ms)
                .unwrap();
        }
        let payload = SessionPayload {
            token: "tok-1".to_owned(),
            user_id: "admin-1".to_owned(),
            username: "admin".to_owned(),
            expires_at_ms,
        };
        format!(
            "{SESSION_COOKIE}={}",
            seal(&payload, TEST_SESSION_SECRET).unwrap()
        )
    }

    fn state_with_tracked_client() -> (CollectorState, i64, GatewayId, DeviceId) {
        let state = CollectorState::new(TEST_ENROLLMENT_TOKEN);
        let enrollment = state
            .enroll(&EnrollRequest {
                enrollment_token: TEST_ENROLLMENT_TOKEN.to_owned(),
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                boot_id: "boot-tb31".to_owned(),
                gateway_name: "lab-gw".to_owned(),
            })
            .unwrap();
        let timestamp = 1_700_000_000_000;
        let mac = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let batch = TelemetryBatch {
            gateway_id: enrollment.gateway_id.clone(),
            boot_id: "boot-tb31".to_owned(),
            sequence: 1,
            sent_at: timestamp,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            device_observations: vec![netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: vec![192, 0, 2, 10],
                hostname: "client-a".to_owned(),
                last_seen_unix_ms: timestamp,
                dhcp: None,
            }],
            flows: vec![FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 51_413,
                remote_ip: vec![198, 51, 100, 10],
                remote_port: 443,
                direction: Direction::Upload as i32,
                upload_bytes: 2_048,
                download_bytes: 512,
                packets: 6,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: mac.clone(),
                scope: FlowScope::Internet as i32,
                path_type: PathType::Forwarded as i32,
                nat: NatType::Snat as i32,
                source_segment: "192.0.2.0/24".to_owned(),
                destination_segment: "internet".to_owned(),
                ..FlowDelta::default()
            }],
            ..TelemetryBatch::default()
        };
        assert_eq!(
            state.accept_batch(&batch).unwrap(),
            BatchDisposition::Accepted
        );
        let client_id: i64 = {
            let inner = state.query();
            inner
                .storage
                .sqlite_connection()
                .unwrap()
                .query_row(
                    "SELECT id FROM devices WHERE gateway_id = ?1 AND mac = ?2",
                    rusqlite::params![&enrollment.gateway_id, &mac],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let (gw_id, dev_id) = {
            let queries = state
                .traffic_queries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                GatewayId(
                    queries
                        .backend
                        .dictionary_id(DictionaryKind::Gateway, &enrollment.gateway_id)
                        .unwrap(),
                ),
                queries
                    .backend
                    .device_id(&enrollment.gateway_id, &mac)
                    .unwrap(),
            )
        };
        (state, client_id, gw_id, dev_id)
    }

    fn insert_untracked_sqlite_client(state: &CollectorState, gateway_id: &str, mac: &[u8]) -> i64 {
        let inner = state.lock();
        let conn = inner.storage.sqlite_connection().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO gateways (id, site_id, name, agent_token_hash, agent_version, status, created_at, last_seen)
             VALUES (?1, 'default', ?1, ?2, '0.1.0', 'online', 1000, 1000)",
            rusqlite::params![gateway_id, vec![0_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO devices (gateway_id, mac, hostname, first_seen, last_seen)
             VALUES (?1, ?2, 'idle-host', 1000, 1000)",
            rusqlite::params![gateway_id, mac],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn publish_tick(cache: &BehaviorCache, current: WindowEvaluation) {
        let mut metrics = BehaviorMetricsSnapshot::default();
        let tick = BehaviorTickEvaluation {
            generation: cache.generation(),
            computed_at_ms: current.output.window.to_ms() + 25,
            rule_version: DEFAULT_RULE_VERSION.to_owned(),
            current,
            late: Vec::new(),
        };
        cache.publish(tick, &mut metrics, || Ok(())).unwrap();
    }

    fn device_record(
        window: BehaviorWindow,
        gw: GatewayId,
        dev: DeviceId,
        rule: BehaviorRuleId,
        upload_bytes: u64,
    ) -> BehaviorJsonlRecord {
        BehaviorJsonlRecord {
            window,
            group: BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: dev,
                scope: BehaviorScope::Internet,
            }),
            coverage: complete_coverage(window),
            features: BehaviorFeatureSummary {
                upload_bytes,
                download_bytes: 500_000,
                active_upload_minutes: 9,
                active_download_minutes: 1,
                distinct_remote_ips: 12,
                distinct_remote_ports: 12,
                unique_sessions: 18,
                bidirectional_peers: 4,
                top10_peer_upload_bytes: upload_bytes,
                unknown_bytes: 1_000_000,
            },
            rules: BTreeMap::from([(
                rule,
                BehaviorRuleHit {
                    rule_version: DEFAULT_RULE_VERSION.to_owned(),
                    hit: true,
                },
            )]),
        }
    }

    fn port_record(
        window: BehaviorWindow,
        gw: GatewayId,
        dev: DeviceId,
        client_port: u16,
    ) -> BehaviorJsonlRecord {
        BehaviorJsonlRecord {
            window,
            group: BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: gw,
                device_id: dev,
                client_ip: CanonicalIp::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
                protocol: 6,
                client_port,
                scope: BehaviorScope::Internet,
            }),
            coverage: complete_coverage(window),
            features: BehaviorFeatureSummary {
                upload_bytes: 80_000_000,
                download_bytes: 1_000_000,
                active_upload_minutes: 8,
                active_download_minutes: 1,
                distinct_remote_ips: 512,
                distinct_remote_ports: 512,
                unique_sessions: 600,
                bidirectional_peers: 20,
                top10_peer_upload_bytes: 10_000_000,
                unknown_bytes: 80_000_000,
            },
            rules: BTreeMap::from([(
                BehaviorRuleId::MultiPeerUpload,
                BehaviorRuleHit {
                    rule_version: DEFAULT_RULE_VERSION.to_owned(),
                    hit: true,
                },
            )]),
        }
    }

    fn mock_clickhouse() -> (
        ClickHouseConfig,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let queries = Arc::new(AtomicUsize::new(0));
        let query_counter = Arc::clone(&queries);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        query_counter.fetch_add(1, Ordering::SeqCst);
                        let _ = serve_clickhouse_request(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        (
            ClickHouseConfig {
                url: format!("http://{address}"),
                database: "default".to_owned(),
                user: None,
                password: None,
                timeout_ms: 2_000,
            },
            queries,
            stop,
            handle,
        )
    }

    fn serve_clickhouse_request(mut stream: TcpStream) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut content_length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse::<usize>().unwrap_or_default();
            }
        }
        let mut body = vec![0; content_length];
        reader.read_exact(&mut body)?;
        let sql = String::from_utf8_lossy(&body);
        let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let response = if normalized
            .contains("SELECT id, gateway_id, mac, hostname, display_name FROM devices FINAL")
        {
            if requested_ids(&normalized).contains(&ch_device_id()) {
                let id = ch_device_id();
                format!(
                    r#"{{"data":[{{"id":{id},"gateway_id":"gw-alpha","mac":"{}","hostname":"client-a","display_name":null}}]}}"#,
                    to_hex(&CH_MAC)
                )
                .into_bytes()
            } else {
                br#"{"data":[]}"#.to_vec()
            }
        } else if normalized.contains("SELECT device_id, ip FROM device_addresses FINAL") {
            if requested_ids(&normalized).contains(&ch_device_id()) {
                format!(
                    r#"{{"data":[{{"device_id":{},"ip":"c000020a"}}]}}"#,
                    ch_device_id()
                )
                .into_bytes()
            } else {
                br#"{"data":[]}"#.to_vec()
            }
        } else {
            br#"{"data":[]}"#.to_vec()
        };
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            response.len()
        )?;
        stream.write_all(&response)
    }

    #[tokio::test]
    async fn api_proxy_enforces_session_cookie_auth_and_forwards_authenticated_requests() {
        let (state, client_id, _, _) = state_with_tracked_client();
        let cookie = issue_ui_cookie(&state);
        let dist = tempdir().unwrap();
        let internal = internal_router(state.clone());
        let ui_app =
            ui::listener::router(dist.path(), state, Arc::from(TEST_SESSION_SECRET), internal);

        let uri = format!("/api/clients/{client_id}/behaviors");
        let (unauth_status, unauth_body, _) = send(&ui_app, Method::GET, &uri, None).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
        assert_eq!(unauth_body, json!({ "error": "unauthorized" }));
        assert!(unauth_body.get("schema_version").is_none());

        let (auth_status, auth_body, _) =
            send(&ui_app, Method::GET, &uri, Some(cookie.as_str())).await;
        assert_eq!(auth_status, StatusCode::OK);
        assert_eq!(auth_body["schema_version"], 1);
        assert_eq!(auth_body["data"]["contract"], "client-behaviors-v1");
        assert_eq!(auth_body["data"]["availability_state"], "disabled");
        assert_eq!(auth_body["data"]["scope"], "internet");
        assert_eq!(auth_body["data"]["items"], json!([]));

        // Proxy forwards query parameters so unknown params still return 400.
        let (bad_query_status, bad_query_body, _) = send(
            &ui_app,
            Method::GET,
            &format!("{uri}?from=0&to=600000"),
            Some(cookie.as_str()),
        )
        .await;
        assert_eq!(bad_query_status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_query_body["schema_version"], 1);
        assert_eq!(bad_query_body["error"]["code"], "invalid_query");
    }

    #[tokio::test]
    async fn input_validation_rejects_bad_ids_unknown_params_and_missing_clients() {
        let (state, client_id, _, _) = state_with_tracked_client();
        let app = internal_router(state);

        // Non-numeric / non-positive IDs -> 400
        for bad_id in ["abc", "0", "-1", "1.5"] {
            let uri = format!("/internal/clients/{bad_id}/behaviors");
            let (status, body, _) = send(&app, Method::GET, &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(body["schema_version"], 1);
            assert_eq!(body["error"]["code"], "invalid_client_id");
        }

        // Unknown/extra query params -> 400
        for query in [
            "from=0&to=600000",
            "scope=all",
            "limit=10",
            "extra=1",
            "foo=",
        ] {
            let uri = format!("/internal/clients/{client_id}/behaviors?{query}");
            let (status, body, _) = send(&app, Method::GET, &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(body["schema_version"], 1);
            assert_eq!(body["error"]["code"], "invalid_query");
        }

        // Missing client ID -> 404
        let (status, body, _) = send(
            &app,
            Method::GET,
            "/internal/clients/999999/behaviors",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["error"]["code"], "not_found");

        // Read-only endpoint rejects writes
        let (post_status, _, _) = send(
            &app,
            Method::POST,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(post_status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn clickhouse_backend_keeps_disabled_and_enabled_contracts_without_sqlite() {
        let (config, query_count, stop, handle) = mock_clickhouse();
        let clickhouse = ClickHouseStorage::open(config).expect("mock clickhouse should open");
        let mut state = CollectorState::with_geo_provider(
            TEST_ENROLLMENT_TOKEN,
            Storage::clickhouse(clickhouse),
            ClassifierHandle::test_default(),
            Arc::new(DisabledGeoProvider),
            PathBuf::from(DEFAULT_GEO_DIRECTORY),
            DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
            IconCacheConfig::default(),
            Arc::new(PolicyService::open_in_memory().unwrap()),
            false,
        )
        .unwrap();

        // Disabled is the default: validation still runs, but no backend query
        // and no SQLite access happens.
        let queries_before = query_count.load(Ordering::SeqCst);
        let app = internal_router(state.clone());
        let (bad_query_status, bad_query_body, _) = send(
            &app,
            Method::GET,
            "/internal/clients/1/behaviors?from=0&to=600000",
            None,
        )
        .await;
        assert_eq!(bad_query_status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_query_body["error"]["code"], "invalid_query");
        let (bad_id_status, bad_id_body, _) = send(
            &app,
            Method::GET,
            "/internal/clients/not-a-number/behaviors",
            None,
        )
        .await;
        assert_eq!(bad_id_status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_id_body["error"]["code"], "invalid_client_id");

        let (status, body, _) =
            send(&app, Method::GET, "/internal/clients/1/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["data"]["contract"], "client-behaviors-v1");
        assert_eq!(body["data"]["availability_state"], "disabled");
        assert_eq!(body["data"]["scope"], "internet");
        assert_eq!(body["data"]["window"], Value::Null);
        assert_eq!(body["data"]["items"], json!([]));
        assert_eq!(body["data"]["coverage"]["completeness"], "unavailable");
        assert_eq!(body["data"]["coverage"]["reason_codes"], json!([]));
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            queries_before,
            "disabled ClickHouse behaviors must issue zero backend queries"
        );

        // Defense-in-depth: if a handle is still marked unsupported the route
        // must answer without panic and without touching SQLite.
        let mut overridden = state.clone();
        overridden.behavior_cache = crate::behavior::BehaviorCacheHandle::unsupported();
        let overridden_app = internal_router(overridden);
        let (guard_status, guard_body, _) = send(
            &overridden_app,
            Method::GET,
            "/internal/clients/1/behaviors",
            None,
        )
        .await;
        assert_eq!(guard_status, StatusCode::OK);
        assert_eq!(
            guard_body["data"]["availability_state"],
            "unsupported_backend"
        );
        assert_eq!(
            guard_body["data"]["coverage"]["reason_codes"],
            json!(["unsupported_backend"])
        );
        assert_eq!(query_count.load(Ordering::SeqCst), queries_before);

        // Enabled: identity resolves through ClickHouse rows. Publish two
        // complete windows so the device behavior is active.
        let behavior_config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&behavior_config);
        let gateway = ch_gateway_id();
        let device = DeviceId(u64::try_from(ch_device_id()).unwrap());
        for step in [0_i64, 1] {
            let window =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            let mut records = vec![device_record(
                window,
                gateway,
                device,
                BehaviorRuleId::SustainedUpload,
                95_000_000,
            )];
            records.sort_by_key(|record| record.group);
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window,
                        coverage: complete_coverage(window),
                        records,
                        rows_examined: 10,
                        groups_tracked: 1,
                        peer_entries_tracked: 0,
                        estimated_memory_bytes: 1_024,
                    },
                    evaluated: vec![(gateway, device)],
                    skipped: Vec::new(),
                },
            );
        }
        state.behavior_cache = cache.handle();
        let app = internal_router(state);
        let uri = format!("/internal/clients/{}/behaviors", ch_device_id());
        let (status, body, _) = send(&app, Method::GET, &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["coverage"]["completeness"], "complete");
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["behavior_id"], "sustained_upload");
        assert_eq!(items[0]["state"], "active");
        assert_eq!(items[0]["group"]["gateway_id"], json!(ch_gateway_id().0));
        assert_eq!(
            items[0]["group"]["device_id"],
            json!(u64::try_from(ch_device_id()).unwrap())
        );
        assert!(query_count.load(Ordering::SeqCst) > queries_before);

        // Unknown client id still returns 404 through the same storage path.
        let (missing_status, missing_body, _) = send(
            &app,
            Method::GET,
            "/internal/clients/987654/behaviors",
            None,
        )
        .await;
        assert_eq!(missing_status, StatusCode::NOT_FOUND);
        assert_eq!(missing_body["error"]["code"], "not_found");

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn distinguishes_all_five_availability_and_coverage_states() {
        let (mut state, client_id, gw_id, dev_id) = state_with_tracked_client();
        let enrolled_gateway_id: String = {
            let inner = state.query();
            inner
                .storage
                .sqlite_connection()
                .unwrap()
                .query_row(
                    "SELECT gateway_id FROM devices WHERE id = ?1",
                    [client_id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let untracked_id = insert_untracked_sqlite_client(
            &state,
            &enrolled_gateway_id,
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        );

        // 1. Disabled
        let app = internal_router(state.clone());
        let (status, body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "disabled");
        assert_eq!(body["data"]["coverage"]["completeness"], "unavailable");
        assert_eq!(body["data"]["coverage"]["reason_codes"], json!([]));
        assert_eq!(body["data"]["items"], json!([]));

        // 2. NotReady (before any tick published, and after a warmup NotReady tick)
        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        state.behavior_cache = cache.handle();
        let app = internal_router(state.clone());

        let (status, body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "not_ready");
        assert_eq!(body["data"]["window"], Value::Null);
        assert_eq!(body["data"]["coverage"]["completeness"], "unavailable");
        assert_eq!(
            body["data"]["coverage"]["reason_codes"],
            json!(["not_ready"])
        );

        let warmup_window = BehaviorWindow::new(BASE_FROM, BASE_TO).unwrap();
        let mut warmup_cov = complete_coverage(warmup_window);
        warmup_cov.completeness = BehaviorCompleteness::Partial;
        warmup_cov.history_unconfirmed = true;
        warmup_cov.scan_partial = true;
        warmup_cov.reason_codes.insert(BehaviorReasonCode::NotReady);
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: warmup_window,
                    coverage: warmup_cov,
                    records: Vec::new(),
                    rows_examined: 0,
                    groups_tracked: 0,
                    peer_entries_tracked: 0,
                    estimated_memory_bytes: 0,
                },
                evaluated: Vec::new(),
                skipped: Vec::new(),
            },
        );
        let (status, body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "not_ready");
        assert_eq!(
            body["data"]["window"],
            json!({ "from_ms": BASE_FROM, "to_ms": BASE_TO })
        );
        assert_eq!(body["data"]["coverage"]["completeness"], "partial");
        assert_eq!(body["data"]["coverage"]["complete"], false);
        assert_eq!(body["data"]["coverage"]["history_unconfirmed"], true);
        assert_eq!(
            body["data"]["coverage"]["reason_codes"],
            json!(["not_ready"])
        );

        // 3. Ready + complete-empty (both tracked client with zero hits AND untracked SQLite client)
        let w1 = BehaviorWindow::new(BASE_FROM + MINUTE, BASE_TO + MINUTE).unwrap();
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w1,
                    coverage: complete_coverage(w1),
                    records: Vec::new(),
                    rows_examined: 10,
                    groups_tracked: 0,
                    peer_entries_tracked: 0,
                    estimated_memory_bytes: 0,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );
        for id in [client_id, untracked_id] {
            let (status, body, _) = send(
                &app,
                Method::GET,
                &format!("/internal/clients/{id}/behaviors"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "client {id}");
            assert_eq!(body["data"]["availability_state"], "ready");
            assert_eq!(body["data"]["coverage"]["completeness"], "complete");
            assert_eq!(body["data"]["coverage"]["complete"], true);
            assert_eq!(body["data"]["coverage"]["reason_codes"], json!([]));
            assert_eq!(body["data"]["items"], json!([]));
            assert_eq!(body["data"]["truncated"], false);
        }

        // 4. Ready + active items (2 consecutive complete hits -> active)
        // Also populate DeviceId::UNIDENTIFIED to prove untracked SQLite clients never
        // collide with or leak UNIDENTIFIED device behavior entries.
        for step in [2_i64, 3] {
            let w =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            let mut records = vec![
                device_record(
                    w,
                    gw_id,
                    DeviceId::UNIDENTIFIED,
                    BehaviorRuleId::SustainedUpload,
                    85_000_000,
                ),
                device_record(
                    w,
                    gw_id,
                    dev_id,
                    BehaviorRuleId::SustainedUpload,
                    90_000_000,
                ),
                port_record(w, gw_id, dev_id, 51_413),
            ];
            records.sort_by_key(|r| r.group);
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records,
                        rows_examined: 600,
                        groups_tracked: 3,
                        peer_entries_tracked: 512,
                        estimated_memory_bytes: 64_000,
                    },
                    evaluated: vec![(gw_id, DeviceId::UNIDENTIFIED), (gw_id, dev_id)],
                    skipped: Vec::new(),
                },
            );
        }
        let (untracked_status, untracked_body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{untracked_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(untracked_status, StatusCode::OK);
        assert_eq!(untracked_body["data"]["availability_state"], "ready");
        assert_eq!(
            untracked_body["data"]["coverage"]["completeness"],
            "complete"
        );
        assert_eq!(untracked_body["data"]["items"], json!([]));
        let (status, body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["coverage"]["completeness"], "complete");
        assert_eq!(body["data"]["coverage"]["complete"], true);
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["behavior_id"], "multi_peer_upload");
        assert_eq!(items[0]["state"], "active");
        assert_eq!(items[0]["consecutive_hits"], 2);
        assert_eq!(items[0]["group"]["kind"], "port");
        assert_eq!(items[0]["group"]["client_ip"], "192.0.2.10");
        assert_eq!(items[0]["group"]["client_port"], 51_413);
        assert_eq!(items[0]["evidence"]["distinct_remote_ips"], 512);
        assert_eq!(items[1]["behavior_id"], "sustained_upload");
        assert_eq!(items[1]["state"], "active");
        assert_eq!(items[1]["group"]["kind"], "device");
        assert_eq!(items[1]["evidence"]["upload_bytes"], 90_000_000);

        // 5. Ready + resolved (3 consecutive complete misses without measured record -> evidence: null)
        for step in [4_i64, 5, 6] {
            let w =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records: Vec::new(),
                        rows_examined: 0,
                        groups_tracked: 0,
                        peer_entries_tracked: 0,
                        estimated_memory_bytes: 0,
                    },
                    evaluated: vec![(gw_id, dev_id)],
                    skipped: Vec::new(),
                },
            );
        }
        let (resolved_status, resolved_body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(resolved_status, StatusCode::OK);
        let resolved_items = resolved_body["data"]["items"].as_array().unwrap();
        assert_eq!(resolved_items.len(), 2);
        for item in resolved_items {
            assert_eq!(item["state"], "resolved");
            assert_eq!(item["consecutive_misses"], 3);
            assert_eq!(item["active_since_window_end_ms"], Value::Null);
            assert_eq!(item["evidence"], Value::Null);
            assert!(item["last_hit_window"].is_object());
            assert!(item["last_hit_evidence"].is_object());
        }

        // 6. Ready + stale/partial (skipping client past stale_tolerance_ms = 3 min)
        let w_stale = BehaviorWindow::new(BASE_FROM + 11 * MINUTE, BASE_TO + 11 * MINUTE).unwrap();
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w_stale,
                    coverage: complete_coverage(w_stale),
                    records: Vec::new(),
                    rows_examined: 0,
                    groups_tracked: 0,
                    peer_entries_tracked: 0,
                    estimated_memory_bytes: 0,
                },
                evaluated: Vec::new(),
                skipped: vec![(gw_id, dev_id)],
            },
        );
        let (status, body, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["coverage"]["completeness"], "partial");
        assert_eq!(body["data"]["coverage"]["complete"], false);
        assert_eq!(body["data"]["coverage"]["scan_partial"], true);
        assert_eq!(
            body["data"]["coverage"]["reason_codes"],
            json!(["budget_candidates_exceeded"])
        );
        let stale_items = body["data"]["items"].as_array().unwrap();
        assert_eq!(stale_items.len(), 2);
        for item in stale_items {
            assert_eq!(item["state"], "stale");
            assert_eq!(item["coverage"]["completeness"], "stale");
            assert_eq!(item["coverage"]["complete"], false);
        }
    }

    fn assert_no_forbidden_keys(value: &Value) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    assert!(
                        !matches!(
                            key.as_str(),
                            "remote_ip" | "remote_ips" | "peers" | "peer_ips" | "path"
                        ),
                        "forbidden key {key:?} exposed in behavior response"
                    );
                    assert_no_forbidden_keys(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    assert_no_forbidden_keys(item);
                }
            }
            _ => {}
        }
    }

    #[tokio::test]
    async fn enforces_hard_64_item_cap_bounded_payload_and_no_raw_remote_ip_leakage() {
        let (mut state, client_id, gw_id, dev_id) = state_with_tracked_client();
        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        state.behavior_cache = cache.handle();

        // Publish 60 active port behaviors (2 consecutive hits) + 10 observing port behaviors (1 hit) = 70 total.
        let w0 = BehaviorWindow::new(BASE_FROM, BASE_TO).unwrap();
        let mut r0: Vec<_> = (10_000_u16..10_060)
            .map(|port| port_record(w0, gw_id, dev_id, port))
            .collect();
        r0.sort_by_key(|r| r.group);
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w0,
                    coverage: complete_coverage(w0),
                    records: r0,
                    rows_examined: 60,
                    groups_tracked: 60,
                    peer_entries_tracked: 512,
                    estimated_memory_bytes: 128_000,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );

        let w1 = BehaviorWindow::new(BASE_FROM + MINUTE, BASE_TO + MINUTE).unwrap();
        let mut r1: Vec<_> = (10_000_u16..10_070)
            .map(|port| port_record(w1, gw_id, dev_id, port))
            .collect();
        r1.sort_by_key(|r| r.group);
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w1,
                    coverage: complete_coverage(w1),
                    records: r1,
                    rows_examined: 70,
                    groups_tracked: 70,
                    peer_entries_tracked: 512,
                    estimated_memory_bytes: 128_000,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );

        let app = internal_router(state);
        let (status, body, byte_len) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["truncated"], true);
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), MAX_CLIENT_ITEMS);
        assert!(items[..60].iter().all(|item| item["state"] == "active"));
        assert!(items[60..].iter().all(|item| item["state"] == "observing"));
        assert!(
            byte_len < 128 * 1024,
            "response must remain strictly bounded, got {byte_len} bytes"
        );

        assert_no_forbidden_keys(&body);
        let serialized = body.to_string();
        assert!(
            !serialized.contains("/data/") && !serialized.contains(".parquet"),
            "response must never expose internal storage paths"
        );
    }

    #[tokio::test]
    async fn cross_gateway_same_device_id_entries_never_merge() {
        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        let gw1 = GatewayId(1);
        let gw2 = GatewayId(2);
        let shared_dev = DeviceId(7);

        for step in [0_i64, 1] {
            let w =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            let mut records = vec![
                device_record(
                    w,
                    gw1,
                    shared_dev,
                    BehaviorRuleId::SustainedUpload,
                    81_000_000,
                ),
                device_record(
                    w,
                    gw2,
                    shared_dev,
                    BehaviorRuleId::SustainedUpload,
                    92_000_000,
                ),
            ];
            records.sort_by_key(|r| r.group);
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records,
                        rows_examined: 2,
                        groups_tracked: 2,
                        peer_entries_tracked: 24,
                        estimated_memory_bytes: 4_096,
                    },
                    evaluated: vec![(gw1, shared_dev), (gw2, shared_dev)],
                    skipped: Vec::new(),
                },
            );
        }

        let handle = cache.handle();
        let all = handle.snapshot_for_client(None, shared_dev);
        assert_eq!(all.items.len(), 2);
        let gateways: Vec<_> = all
            .items
            .iter()
            .map(|item| match item.group {
                BehaviorGroupKey::Device(d) => (d.gateway_id, item.features.unwrap().upload_bytes),
                BehaviorGroupKey::Port(p) => (p.gateway_id, item.features.unwrap().upload_bytes),
            })
            .collect();
        assert_eq!(gateways, vec![(gw1, 81_000_000), (gw2, 92_000_000)]);

        let only_gw1 = handle.snapshot_for_client(Some(gw1), shared_dev);
        assert_eq!(only_gw1.items.len(), 1);
        assert_eq!(only_gw1.items[0].features.unwrap().upload_bytes, 81_000_000);

        let only_gw2 = handle.snapshot_for_client(Some(gw2), shared_dev);
        assert_eq!(only_gw2.items.len(), 1);
        assert_eq!(only_gw2.items[0].features.unwrap().upload_bytes, 92_000_000);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_endpoint_isolates_same_mac_across_distinct_gateways() {
        let state = CollectorState::new(TEST_ENROLLMENT_TOKEN);
        let timestamp = 1_700_000_000_000;
        let mac = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x22];

        for (seq, gateway_id) in [(1_u64, "gw-alpha"), (2, "gw-beta")] {
            {
                let inner = state.lock();
                inner
                    .storage
                    .sqlite_connection()
                    .unwrap()
                    .execute(
                        "INSERT OR IGNORE INTO gateways (id, site_id, name, agent_token_hash, agent_version, status, created_at, last_seen)
                         VALUES (?1, 'default', ?1, ?2, '0.1.0', 'online', 1000, 1000)",
                        rusqlite::params![gateway_id, vec![0_u8; 32]],
                    )
                    .unwrap();
            }
            let batch = TelemetryBatch {
                gateway_id: gateway_id.to_owned(),
                boot_id: format!("boot-{gateway_id}"),
                sequence: seq,
                sent_at: timestamp,
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                device_observations: vec![netqmon_protocol::v1::DeviceObservation {
                    mac: mac.clone(),
                    ip: vec![192, 0, 2, 22],
                    hostname: format!("host-{gateway_id}"),
                    last_seen_unix_ms: timestamp,
                    dhcp: None,
                }],
                flows: vec![FlowDelta {
                    ip_version: 4,
                    protocol: 6,
                    client_ip: vec![192, 0, 2, 22],
                    client_port: 52_000,
                    remote_ip: vec![198, 51, 100, 22],
                    remote_port: 443,
                    direction: Direction::Upload as i32,
                    upload_bytes: 1_024,
                    download_bytes: 256,
                    packets: 4,
                    first_seen_unix_ms: timestamp,
                    last_seen_unix_ms: timestamp,
                    lifecycle: FlowLifecycle::Ended as i32,
                    client_mac: mac.clone(),
                    scope: FlowScope::Internet as i32,
                    path_type: PathType::Forwarded as i32,
                    nat: NatType::Snat as i32,
                    source_segment: "192.0.2.0/24".to_owned(),
                    destination_segment: "internet".to_owned(),
                    ..FlowDelta::default()
                }],
                ..TelemetryBatch::default()
            };
            assert_eq!(
                state.accept_batch(&batch).unwrap(),
                BatchDisposition::Accepted
            );
        }

        let lookup_client = |gw: &str| -> (i64, GatewayId, DeviceId) {
            let client_id: i64 = {
                let inner = state.query();
                inner
                    .storage
                    .sqlite_connection()
                    .unwrap()
                    .query_row(
                        "SELECT id FROM devices WHERE gateway_id = ?1 AND mac = ?2",
                        rusqlite::params![gw, &mac],
                        |row| row.get(0),
                    )
                    .unwrap()
            };
            let queries = state
                .traffic_queries
                .as_ref()
                .unwrap()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                client_id,
                GatewayId(
                    queries
                        .backend
                        .dictionary_id(DictionaryKind::Gateway, gw)
                        .unwrap(),
                ),
                queries.backend.device_id(gw, &mac).unwrap(),
            )
        };
        let (client_a, gw_a, dev_a) = lookup_client("gw-alpha");
        let (client_b, gw_b, dev_b) = lookup_client("gw-beta");
        assert_ne!(client_a, client_b);
        assert_ne!(gw_a, gw_b);

        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        for step in [0_i64, 1] {
            let w =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            let mut records = vec![
                device_record(w, gw_a, dev_a, BehaviorRuleId::SustainedUpload, 83_000_000),
                device_record(
                    w,
                    gw_b,
                    dev_b,
                    BehaviorRuleId::SustainedDownload,
                    94_000_000,
                ),
            ];
            records.sort_by_key(|r| r.group);
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records,
                        rows_examined: 2,
                        groups_tracked: 2,
                        peer_entries_tracked: 24,
                        estimated_memory_bytes: 4_096,
                    },
                    evaluated: vec![(gw_a, dev_a), (gw_b, dev_b)],
                    skipped: Vec::new(),
                },
            );
        }

        let mut state = state;
        state.behavior_cache = cache.handle();
        let app = internal_router(state);

        let (status_a, body_a, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_a}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status_a, StatusCode::OK);
        assert_eq!(body_a["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            body_a["data"]["items"][0]["behavior_id"],
            "sustained_upload"
        );
        assert_eq!(body_a["data"]["items"][0]["group"]["gateway_id"], gw_a.0);

        let (status_b, body_b, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_b}/behaviors"),
            None,
        )
        .await;
        assert_eq!(status_b, StatusCode::OK);
        assert_eq!(body_b["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            body_b["data"]["items"][0]["behavior_id"],
            "sustained_download"
        );
        assert_eq!(body_b["data"]["items"][0]["group"]["gateway_id"], gw_b.0);
    }

    #[tokio::test]
    async fn existing_client_relations_and_v2_routes_remain_unaffected() {
        let (state, client_id, _, _) = state_with_tracked_client();
        let app = internal_router(state);

        for suffix in ["applications", "associations/v2", "flows/v2", "behaviors"] {
            let uri = format!("/internal/clients/{client_id}/{suffix}");
            let (status, body, _) = send(&app, Method::GET, &uri, None).await;
            assert_eq!(status, StatusCode::OK, "{uri}");
            assert_eq!(body["schema_version"], 1, "{uri}");
        }
    }

    #[tokio::test]
    async fn insights_behaviors_api_proxy_enforces_session_cookie_auth_and_forwards_queries() {
        let (state, _, _, _) = state_with_tracked_client();
        let cookie = issue_ui_cookie(&state);
        let dist = tempdir().unwrap();
        let internal = internal_router(state.clone());
        let ui_app =
            ui::listener::router(dist.path(), state, Arc::from(TEST_SESSION_SECRET), internal);

        let uri = "/api/insights/behaviors";
        let (unauth_status, unauth_body, _) = send(&ui_app, Method::GET, uri, None).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
        assert_eq!(unauth_body, json!({ "error": "unauthorized" }));
        assert!(unauth_body.get("schema_version").is_none());

        let (auth_status, auth_body, _) =
            send(&ui_app, Method::GET, uri, Some(cookie.as_str())).await;
        assert_eq!(auth_status, StatusCode::OK);
        assert_eq!(auth_body["schema_version"], 1);
        assert_eq!(
            auth_body["data"]["contract"],
            "insights-behaviors-summary-v1"
        );
        assert_eq!(auth_body["data"]["availability_state"], "disabled");
        assert_eq!(auth_body["data"]["scope"], "internet");
        assert_eq!(auth_body["data"]["active_count"], 0);
        assert_eq!(auth_body["data"]["truncated"], false);
        assert_eq!(auth_body["data"]["items"], json!([]));

        let (bad_query_status, bad_query_body, _) = send(
            &ui_app,
            Method::GET,
            "/api/insights/behaviors?limit=5",
            Some(cookie.as_str()),
        )
        .await;
        assert_eq!(bad_query_status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_query_body["schema_version"], 1);
        assert_eq!(bad_query_body["error"]["code"], "invalid_query");
    }

    #[tokio::test]
    async fn insights_behaviors_rejects_unknown_query_params_and_writes() {
        let (state, _, _, _) = state_with_tracked_client();
        let app = internal_router(state);

        for query in [
            "from=0&to=600000",
            "limit=8",
            "scope=all",
            "extra=1",
            "foo=",
        ] {
            let uri = format!("/internal/insights/behaviors?{query}");
            let (status, body, _) = send(&app, Method::GET, &uri, None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(body["schema_version"], 1);
            assert_eq!(body["error"]["code"], "invalid_query");
        }

        let (post_status, _, _) =
            send(&app, Method::POST, "/internal/insights/behaviors", None).await;
        assert_eq!(post_status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn insights_behaviors_clickhouse_disabled_and_enabled_resolution_without_sqlite() {
        let (config, query_count, stop, handle) = mock_clickhouse();
        let clickhouse = ClickHouseStorage::open(config).expect("mock clickhouse should open");
        let mut state = CollectorState::with_geo_provider(
            TEST_ENROLLMENT_TOKEN,
            Storage::clickhouse(clickhouse),
            ClassifierHandle::test_default(),
            Arc::new(DisabledGeoProvider),
            PathBuf::from(DEFAULT_GEO_DIRECTORY),
            DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
            IconCacheConfig::default(),
            Arc::new(PolicyService::open_in_memory().unwrap()),
            false,
        )
        .unwrap();

        let queries_before = query_count.load(Ordering::SeqCst);
        let app = internal_router(state.clone());

        let (bad_status, bad_body, _) = send(
            &app,
            Method::GET,
            "/internal/insights/behaviors?limit=5",
            None,
        )
        .await;
        assert_eq!(bad_status, StatusCode::BAD_REQUEST);
        assert_eq!(bad_body["error"]["code"], "invalid_query");

        let (status, body, _) = send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["data"]["contract"], "insights-behaviors-summary-v1");
        assert_eq!(body["data"]["availability_state"], "disabled");
        assert_eq!(body["data"]["scope"], "internet");
        assert_eq!(body["data"]["window"], Value::Null);
        assert_eq!(body["data"]["active_count"], 0);
        assert_eq!(body["data"]["truncated"], false);
        assert_eq!(body["data"]["items"], json!([]));
        assert_eq!(body["data"]["coverage"]["completeness"], "unavailable");
        assert_eq!(body["data"]["coverage"]["reason_codes"], json!([]));
        assert_eq!(query_count.load(Ordering::SeqCst), queries_before);

        // Defense-in-depth guard for a handle still marked unsupported.
        let mut overridden = state.clone();
        overridden.behavior_cache = crate::behavior::BehaviorCacheHandle::unsupported();
        let overridden_app = internal_router(overridden);
        let (guard_status, guard_body, _) = send(
            &overridden_app,
            Method::GET,
            "/internal/insights/behaviors",
            None,
        )
        .await;
        assert_eq!(guard_status, StatusCode::OK);
        assert_eq!(
            guard_body["data"]["availability_state"],
            "unsupported_backend"
        );
        assert_eq!(
            guard_body["data"]["coverage"]["reason_codes"],
            json!(["unsupported_backend"])
        );
        assert_eq!(query_count.load(Ordering::SeqCst), queries_before);

        // Enabled: summary candidates resolve through ClickHouse rows.
        let behavior_config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&behavior_config);
        let gateway = ch_gateway_id();
        let device = DeviceId(u64::try_from(ch_device_id()).unwrap());
        for step in [0_i64, 1] {
            let window =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            let mut records = vec![device_record(
                window,
                gateway,
                device,
                BehaviorRuleId::SustainedUpload,
                95_000_000,
            )];
            records.sort_by_key(|record| record.group);
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window,
                        coverage: complete_coverage(window),
                        records,
                        rows_examined: 10,
                        groups_tracked: 1,
                        peer_entries_tracked: 0,
                        estimated_memory_bytes: 1_024,
                    },
                    evaluated: vec![(gateway, device)],
                    skipped: Vec::new(),
                },
            );
        }
        state.behavior_cache = cache.handle();
        let app = internal_router(state);
        let (status, body, _) = send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["active_count"], 1);
        assert_eq!(body["data"]["truncated"], false);
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["behavior_id"], "sustained_upload");
        assert_eq!(items[0]["client"]["id"], json!(ch_device_id()));
        assert_eq!(items[0]["client"]["name"], "client-a");
        assert_eq!(items[0]["client"]["mac"], "02:00:00:00:00:21");
        assert_eq!(items[0]["client"]["ip"], "192.0.2.10");

        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn insights_behaviors_handles_availability_states_client_resolution_and_8_item_cap() {
        let (mut state, client_id, gw_id, dev_id) = state_with_tracked_client();

        // 1. Disabled
        let app = internal_router(state.clone());
        let (status, body, _) = send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "disabled");
        assert_eq!(body["data"]["items"], json!([]));
        assert_eq!(body["data"]["active_count"], 0);

        // 2. NotReady before any tick
        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        state.behavior_cache = cache.handle();
        let app = internal_router(state.clone());
        let (status, body, _) = send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "not_ready");
        assert_eq!(
            body["data"]["coverage"]["reason_codes"],
            json!(["not_ready"])
        );
        assert_eq!(body["data"]["items"], json!([]));

        // 3. Ready + complete-empty
        let w0 = BehaviorWindow::new(BASE_FROM, BASE_TO).unwrap();
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w0,
                    coverage: complete_coverage(w0),
                    records: Vec::new(),
                    rows_examined: 4,
                    groups_tracked: 0,
                    peer_entries_tracked: 0,
                    estimated_memory_bytes: 0,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );
        let (status, body, _) = send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["coverage"]["completeness"], "complete");
        assert_eq!(body["data"]["items"], json!([]));
        assert_eq!(body["data"]["active_count"], 0);
        assert_eq!(body["data"]["truncated"], false);

        // 4. Hard 8-item cap with active prioritization, UNIDENTIFIED & unresolvable
        //    device skipping, and no forbidden keys.
        let unresolvable_dev = DeviceId(99_999);
        let w1 = BehaviorWindow::new(BASE_FROM + MINUTE, BASE_TO + MINUTE).unwrap();
        let mut r1 = vec![
            device_record(
                w1,
                gw_id,
                DeviceId::UNIDENTIFIED,
                BehaviorRuleId::SustainedUpload,
                90_000_000,
            ),
            device_record(
                w1,
                gw_id,
                unresolvable_dev,
                BehaviorRuleId::SustainedUpload,
                90_000_000,
            ),
        ];
        // 6 ports hit in w1 + w2 -> active; 4 more ports hit only in w2 -> observing = 10 total.
        for port in 20_000_u16..20_006 {
            r1.push(port_record(w1, gw_id, dev_id, port));
        }
        r1.sort_by_key(|r| r.group);
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w1,
                    coverage: complete_coverage(w1),
                    records: r1,
                    rows_examined: 100,
                    groups_tracked: 8,
                    peer_entries_tracked: 512,
                    estimated_memory_bytes: 32_000,
                },
                evaluated: vec![
                    (gw_id, DeviceId::UNIDENTIFIED),
                    (gw_id, unresolvable_dev),
                    (gw_id, dev_id),
                ],
                skipped: Vec::new(),
            },
        );

        let w2 = BehaviorWindow::new(BASE_FROM + 2 * MINUTE, BASE_TO + 2 * MINUTE).unwrap();
        let mut r2 = vec![
            device_record(
                w2,
                gw_id,
                DeviceId::UNIDENTIFIED,
                BehaviorRuleId::SustainedUpload,
                90_000_000,
            ),
            device_record(
                w2,
                gw_id,
                unresolvable_dev,
                BehaviorRuleId::SustainedUpload,
                90_000_000,
            ),
        ];
        for port in 20_000_u16..20_010 {
            r2.push(port_record(w2, gw_id, dev_id, port));
        }
        r2.sort_by_key(|r| r.group);
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w2,
                    coverage: complete_coverage(w2),
                    records: r2,
                    rows_examined: 120,
                    groups_tracked: 12,
                    peer_entries_tracked: 512,
                    estimated_memory_bytes: 40_000,
                },
                evaluated: vec![
                    (gw_id, DeviceId::UNIDENTIFIED),
                    (gw_id, unresolvable_dev),
                    (gw_id, dev_id),
                ],
                skipped: Vec::new(),
            },
        );

        // Verify direct BehaviorCacheHandle::snapshot_summary respects MAX_SUMMARY_ITEMS too.
        let direct = cache.handle().snapshot_summary();
        assert_eq!(direct.items.len(), MAX_SUMMARY_ITEMS);
        assert!(direct.truncated);
        assert!(
            direct
                .items
                .iter()
                .all(|item| super::item_device(item).1 != DeviceId::UNIDENTIFIED)
        );

        let (status, body, byte_len) =
            send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["schema_version"], 1);
        assert_eq!(body["data"]["contract"], "insights-behaviors-summary-v1");
        assert_eq!(body["data"]["availability_state"], "ready");
        assert_eq!(body["data"]["active_count"], 6);
        assert_eq!(body["data"]["truncated"], true);
        let items = body["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), MAX_SUMMARY_ITEMS);
        assert!(items[..6].iter().all(|item| item["state"] == "active"));
        assert!(items[6..].iter().all(|item| item["state"] == "observing"));
        for item in items {
            assert_eq!(item["client"]["id"], client_id);
            assert_eq!(item["client"]["name"], "client-a");
            assert_eq!(item["client"]["ip"], "192.0.2.10");
        }
        assert!(byte_len < 64 * 1024);
        assert_no_forbidden_keys(&body);
        let serialized = body.to_string();
        assert!(!serialized.contains("/data/") && !serialized.contains(".parquet"));

        // 5. Partial coverage propagation when any candidate was skipped.
        let w3 = BehaviorWindow::new(BASE_FROM + 3 * MINUTE, BASE_TO + 3 * MINUTE).unwrap();
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w3,
                    coverage: complete_coverage(w3),
                    records: Vec::new(),
                    rows_examined: 0,
                    groups_tracked: 0,
                    peer_entries_tracked: 0,
                    estimated_memory_bytes: 0,
                },
                evaluated: Vec::new(),
                skipped: vec![(gw_id, dev_id)],
            },
        );
        let (partial_status, partial_body, _) =
            send(&app, Method::GET, "/internal/insights/behaviors", None).await;
        assert_eq!(partial_status, StatusCode::OK);
        assert_eq!(partial_body["data"]["coverage"]["completeness"], "partial");
        assert_eq!(partial_body["data"]["coverage"]["complete"], false);
        assert_eq!(
            partial_body["data"]["coverage"]["reason_codes"],
            json!(["budget_candidates_exceeded"])
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn existing_insights_endpoint_output_is_unchanged_when_behaviors_are_active() {
        let (mut state, client_id, gw_id, dev_id) = state_with_tracked_client();
        let enrollment_gw: String = {
            let inner = state.query();
            inner
                .storage
                .sqlite_connection()
                .unwrap()
                .query_row(
                    "SELECT gateway_id FROM devices WHERE id = ?1",
                    [client_id],
                    |row| row.get(0),
                )
                .unwrap()
        };
        // Ingest 60 distinct remote IPs so existing destination.fanout_spike fires.
        let timestamp = 1_700_000_060_000_u64;
        let mac = vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x11];
        let flows: Vec<FlowDelta> = (1_u8..=60)
            .map(|octet| FlowDelta {
                ip_version: 4,
                protocol: 6,
                client_ip: vec![192, 0, 2, 10],
                client_port: 51_413,
                remote_ip: vec![198, 51, 100, octet],
                remote_port: 443,
                direction: Direction::Upload as i32,
                upload_bytes: 4_096,
                download_bytes: 512,
                packets: 4,
                first_seen_unix_ms: timestamp,
                last_seen_unix_ms: timestamp,
                lifecycle: FlowLifecycle::Ended as i32,
                client_mac: mac.clone(),
                scope: FlowScope::Internet as i32,
                path_type: PathType::Forwarded as i32,
                nat: NatType::Snat as i32,
                source_segment: "192.0.2.0/24".to_owned(),
                destination_segment: "internet".to_owned(),
                ..FlowDelta::default()
            })
            .collect();
        let batch = TelemetryBatch {
            gateway_id: enrollment_gw,
            boot_id: "boot-tb31".to_owned(),
            sequence: 2,
            sent_at: timestamp,
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            flows,
            ..TelemetryBatch::default()
        };
        assert_eq!(
            state.accept_batch(&batch).unwrap(),
            BatchDisposition::Accepted
        );

        let insights_uri = format!(
            "/internal/insights?from={}&to={}&limit=100",
            timestamp - 3_600_000,
            timestamp + 60_000
        );
        let app_before = internal_router(state.clone());
        let (before_status, before_body, _) =
            send(&app_before, Method::GET, &insights_uri, None).await;
        assert_eq!(before_status, StatusCode::OK);
        assert!(
            before_body["data"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["code"] == "destination.fanout_spike"),
            "baseline fixture must trigger existing destination.fanout_spike insight"
        );

        // Enable and populate active multi_peer_upload behavior on the same client.
        let config = BehaviorConfig {
            enabled: true,
            ..BehaviorConfig::default()
        };
        let cache = BehaviorCache::new(&config);
        for step in [0_i64, 1] {
            let w =
                BehaviorWindow::new(BASE_FROM + step * MINUTE, BASE_TO + step * MINUTE).unwrap();
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records: vec![port_record(w, gw_id, dev_id, 51_413)],
                        rows_examined: 600,
                        groups_tracked: 1,
                        peer_entries_tracked: 512,
                        estimated_memory_bytes: 32_000,
                    },
                    evaluated: vec![(gw_id, dev_id)],
                    skipped: Vec::new(),
                },
            );
        }
        state.behavior_cache = cache.handle();
        let app_after = internal_router(state);

        let (after_status, after_body, _) =
            send(&app_after, Method::GET, &insights_uri, None).await;
        assert_eq!(after_status, StatusCode::OK);
        assert_eq!(
            before_body, after_body,
            "existing /internal/insights output must remain 100% unchanged when behaviors are active"
        );

        let (summary_status, summary_body, _) = send(
            &app_after,
            Method::GET,
            "/internal/insights/behaviors",
            None,
        )
        .await;
        assert_eq!(summary_status, StatusCode::OK);
        assert_eq!(summary_body["data"]["active_count"], 1);
        assert_eq!(
            summary_body["data"]["items"][0]["behavior_id"],
            "multi_peer_upload"
        );
        assert_eq!(summary_body["data"]["items"][0]["client"]["id"], client_id);
    }

    #[tokio::test]
    async fn behavior_episode_history_persists_lifecycle_and_serves_endpoints() {
        let (mut state, client_id, gw_id, dev_id) = state_with_tracked_client();

        // 1. Disabled returns availability_state=disabled without error.
        let disabled_app = internal_router(state.clone());
        let (st, body, _) = send(
            &disabled_app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behavior-history?window=24h"),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["data"]["contract"], "client-behaviors-history-v1");
        assert_eq!(body["data"]["availability_state"], "disabled");

        // 2. Enable cache with history channel and drive Observing -> Active -> Peak -> Resolved.
        let config = BehaviorConfig {
            enabled: true,
            history_retention_days: 14,
            ..BehaviorConfig::default()
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let cache = BehaviorCache::with_history_channel(&config, tx);
        let mut identity_cache = std::collections::HashMap::new();
        let now_floor = {
            let now = i64::try_from(unix_time_ms()).unwrap_or(BASE_TO);
            now - now.rem_euclid(MINUTE)
        };
        let base_from = now_floor - 20 * MINUTE;
        let base_to = base_from + 10 * MINUTE;

        // Step 0: Observing only -> must NOT persist.
        let w0 = BehaviorWindow::new(base_from, base_to).unwrap();
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w0,
                    coverage: complete_coverage(w0),
                    records: vec![device_record(
                        w0,
                        gw_id,
                        dev_id,
                        BehaviorRuleId::SustainedUpload,
                        90_000_000,
                    )],
                    rows_examined: 100,
                    groups_tracked: 1,
                    peer_entries_tracked: 8,
                    estimated_memory_bytes: 8_000,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );
        assert!(
            rx.try_recv().is_err(),
            "Observing must not persist an episode"
        );

        // Step 1: 2nd hit -> Active, persisted!
        let w1 = BehaviorWindow::new(base_from + MINUTE, base_to + MINUTE).unwrap();
        let peak_rec = device_record(
            w1,
            gw_id,
            dev_id,
            BehaviorRuleId::SustainedUpload,
            250_000_000,
        );
        publish_tick(
            &cache,
            WindowEvaluation {
                output: BehaviorEvaluationOutput {
                    window: w1,
                    coverage: complete_coverage(w1),
                    records: vec![peak_rec],
                    rows_examined: 100,
                    groups_tracked: 1,
                    peer_entries_tracked: 8,
                    estimated_memory_bytes: 8_000,
                },
                evaluated: vec![(gw_id, dev_id)],
                skipped: Vec::new(),
            },
        );
        let batch1 = rx.try_recv().expect("Active activation must emit mutation");
        crate::behavior::history::apply_mutations_blocking(&state, &batch1, &mut identity_cache);

        // Steps 2..=4: 3 consecutive misses -> Resolved with peak preserved!
        for step in 2_i64..=4 {
            let w =
                BehaviorWindow::new(base_from + step * MINUTE, base_to + step * MINUTE).unwrap();
            publish_tick(
                &cache,
                WindowEvaluation {
                    output: BehaviorEvaluationOutput {
                        window: w,
                        coverage: complete_coverage(w),
                        records: Vec::new(),
                        rows_examined: 0,
                        groups_tracked: 0,
                        peer_entries_tracked: 0,
                        estimated_memory_bytes: 0,
                    },
                    evaluated: vec![(gw_id, dev_id)],
                    skipped: Vec::new(),
                },
            );
            if let Ok(mutations) = rx.try_recv() {
                crate::behavior::history::apply_mutations_blocking(
                    &state,
                    &mutations,
                    &mut identity_cache,
                );
            }
        }

        state.behavior_cache = cache.handle();
        let app = internal_router(state);

        // Client history endpoint returns the resolved episode with 250 MB peak.
        let (cst, cbody, _) = send(
            &app,
            Method::GET,
            &format!("/internal/clients/{client_id}/behavior-history?window=24h"),
            None,
        )
        .await;
        assert_eq!(cst, StatusCode::OK);
        assert_eq!(cbody["data"]["availability_state"], "ready");
        assert_eq!(cbody["data"]["retention_days"], 14);
        let citems = cbody["data"]["items"].as_array().unwrap();
        assert_eq!(citems.len(), 1);
        assert_eq!(citems[0]["behavior_id"], "sustained_upload");
        assert_eq!(citems[0]["state"], "resolved");
        assert_eq!(citems[0]["peak_consecutive_hits"], 2);
        assert_eq!(citems[0]["peak_evidence"]["upload_bytes"], 250_000_000);
        assert_eq!(citems[0]["ended_at_ms"], base_to + 4 * MINUTE);

        // Insights history endpoint resolves client metadata and respects behavior_id filter.
        let (ist, ibody, _) = send(
            &app,
            Method::GET,
            "/internal/insights/behavior-history?window=7d&behavior_id=sustained_upload",
            None,
        )
        .await;
        assert_eq!(ist, StatusCode::OK);
        assert_eq!(ibody["data"]["contract"], "insights-behaviors-history-v1");
        let iitems = ibody["data"]["items"].as_array().unwrap();
        assert_eq!(iitems.len(), 1);
        assert_eq!(iitems[0]["client"]["id"], client_id);
        assert_eq!(iitems[0]["peak_evidence"]["upload_bytes"], 250_000_000);

        // New tb-v2 behavior_id filters are accepted by history endpoints.
        for valid_id in ["sustained_bidirectional", "device_multi_peer_upload"] {
            let (st, body, _) = send(
                &app,
                Method::GET,
                &format!("/internal/clients/{client_id}/behavior-history?window=7d&behavior_id={valid_id}"),
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::OK,
                "expected 200 for behavior_id={valid_id}"
            );
            assert_eq!(body["data"]["items"].as_array().unwrap().len(), 0);
        }

        // Validation rejects bad windows, limits, and unknown params.
        for bad_uri in [
            format!("/internal/clients/{client_id}/behavior-history?window=99d"),
            format!("/internal/clients/{client_id}/behavior-history?window=24h&from=0&to=60000"),
            format!("/internal/clients/{client_id}/behavior-history?limit=0"),
            format!("/internal/clients/{client_id}/behavior-history?limit=101"),
            format!("/internal/clients/{client_id}/behavior-history?behavior_id=invalid"),
            format!("/internal/clients/{client_id}/behavior-history?foo=bar"),
        ] {
            let (bad_st, _, _) = send(&app, Method::GET, &bad_uri, None).await;
            assert_eq!(
                bad_st,
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }
        let (nf_st, _, _) = send(
            &app,
            Method::GET,
            "/internal/clients/999999/behavior-history?window=24h",
            None,
        )
        .await;
        assert_eq!(nf_st, StatusCode::NOT_FOUND);
    }
}
