use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::OptionalExtension;
#[cfg(feature = "storage-v2")]
use rusqlite::params;
#[cfg(feature = "storage-v2")]
use rusqlite::types::Value as SqlValue;
#[cfg(feature = "storage-v2")]
use rusqlite::{Connection, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use netqmon_geo::GeoProvider;

use crate::CollectorState;
use crate::geo_updater::{self, GeoUpdateError, GeoUpdateGuard};
use crate::realtime::format_ip;

const SCHEMA_VERSION: u8 = 1;
const DEFAULT_PAGE_SIZE: u32 = 50;
const MAX_PAGE_SIZE: u32 = 200;
const MAX_OFFSET: u64 = 1_000_000;
const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
const DEFAULT_GATEWAY_OFFLINE_AFTER_MS: u64 = 30_000;
const DEFAULT_INSIGHT_WINDOW_MS: u64 = DAY_MS;
const MAX_INSIGHT_WINDOW_MS: u64 = 30 * DAY_MS;
const TRAFFIC_BACKEND_UNAVAILABLE: &str = "traffic storage backend unavailable";
const PROTOCOL_APPLICATION_PREFIX: &str = "protocol:";

pub(crate) fn effective_application_id<'a>(
    application: &'a str,
    protocol: &'a str,
) -> (std::borrow::Cow<'a, str>, bool) {
    if matches!(application, "" | "unknown") && !matches!(protocol, "" | "unknown") {
        (
            format!("{PROTOCOL_APPLICATION_PREFIX}{protocol}").into(),
            true,
        )
    } else if application.is_empty() {
        ("unknown".into(), false)
    } else {
        (application.into(), false)
    }
}

mod execution;
mod geo_accumulator;
#[cfg(feature = "storage-v2")]
pub(crate) mod store;
pub(crate) mod summary_cache;

pub(crate) fn router() -> Router<CollectorState> {
    let router = Router::new()
        .route("/internal/overview", get(overview))
        .route("/internal/overview/status", get(overview_status))
        .route("/internal/traffic", get(traffic))
        .route("/internal/clients", get(clients))
        .route(
            "/internal/clients/{id}",
            get(client_detail).put(update_client_info),
        )
        .route("/internal/clients/{id}/{relation}", get(client_related))
        .route("/internal/applications", get(applications))
        .route("/internal/organizations", get(organizations))
        .route("/internal/protocols", get(protocols))
        .route("/internal/applications/{id}", get(application_detail))
        .route(
            "/internal/applications/{id}/{relation}",
            get(application_related),
        )
        .route("/internal/domains", get(domains))
        .route("/internal/destinations", get(destinations))
        .route("/internal/geo", get(geo_summary))
        .route("/internal/insights", get(insights))
        .route("/internal/flows", get(flows))
        .route(
            "/internal/settings/retention",
            get(get_retention).put(put_retention),
        )
        .route("/internal/settings/retention/run", post(run_retention))
        .route("/internal/settings/rules/reload", post(reload_rules))
        .route("/internal/settings/diagnostics", get(diagnostics))
        .route("/internal/settings/geo", get(get_geo_settings))
        .route("/internal/settings/geo/update", post(post_geo_update))
        .route("/internal/settings/license", get(get_license))
        .route(
            "/internal/settings/license/activate",
            post(activate_license),
        )
        .route("/internal/settings/license/check", post(check_license));
    execution::wrap(router)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateLicenseRequest {
    license_key: String,
}

async fn get_license(State(state): State<CollectorState>) -> Response {
    match state.license.status() {
        Ok(status) => Json(SuccessEnvelope {
            schema_version: SCHEMA_VERSION,
            data: status,
            pagination: None,
            precision: None,
        })
        .into_response(),
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "license_state_error",
            &error,
        ),
    }
}

async fn activate_license(
    State(state): State<CollectorState>,
    Json(request): Json<ActivateLicenseRequest>,
) -> Response {
    if request.license_key.trim().is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_license_key",
            "license_key must not be empty",
        );
    }
    match state.license.activate(request.license_key.trim()).await {
        Ok(status) => Json(SuccessEnvelope {
            schema_version: SCHEMA_VERSION,
            data: status,
            pagination: None,
            precision: None,
        })
        .into_response(),
        Err(error) => api_error(StatusCode::BAD_GATEWAY, "license_activation_failed", &error),
    }
}

async fn check_license(State(state): State<CollectorState>) -> Response {
    match state.license.check().await {
        Ok(status) => Json(SuccessEnvelope {
            schema_version: SCHEMA_VERSION,
            data: status,
            pagination: None,
            precision: None,
        })
        .into_response(),
        Err(error) => api_error(StatusCode::BAD_GATEWAY, "license_check_failed", &error),
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    limit: Option<u32>,
    offset: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OverviewQuery {
    limit: Option<u32>,
    offset: Option<u64>,
    #[cfg_attr(not(feature = "storage-v2"), allow(dead_code))]
    #[serde(default)]
    summary: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowPageQuery {
    limit: Option<u32>,
    offset: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationListQuery {
    limit: Option<u32>,
    offset: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    #[cfg_attr(not(feature = "storage-v2"), allow(dead_code))]
    #[serde(default)]
    summary: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationDetailQuery {
    limit: Option<u32>,
    offset: Option<u64>,
    category: Option<String>,
    from: Option<u64>,
    to: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationQuery {
    from: Option<u64>,
    to: Option<u64>,
    limit: Option<u32>,
    offset: Option<u64>,
    lang: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeoQuery {
    from: Option<u64>,
    to: Option<u64>,
    lang: Option<String>,
}

#[derive(Clone, Copy, Debug)]
struct Page {
    limit: u32,
    offset: u64,
}

#[derive(Serialize)]
struct SuccessEnvelope<T> {
    schema_version: u8,
    data: T,
    pagination: Option<Pagination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    precision: Option<Value>,
}

#[derive(Serialize)]
struct Pagination {
    limit: u32,
    offset: u64,
    total: u64,
}

impl Page {
    fn parse(query: Result<Query<PageQuery>, QueryRejection>) -> Result<Self, Box<Response>> {
        let Query(query) = query.map_err(|error| {
            Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                &error.body_text(),
            ))
        })?;
        Self::from_query(query)
    }

    fn from_query(query: PageQuery) -> Result<Self, Box<Response>> {
        let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
        let offset = query.offset.unwrap_or(0);
        if limit == 0 || limit > MAX_PAGE_SIZE {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_pagination",
                "limit must be between 1 and 200",
            )));
        }
        if offset > MAX_OFFSET {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_pagination",
                "offset must not exceed 1000000",
            )));
        }
        Ok(Self { limit, offset })
    }
}

fn query_window(from: Option<u64>, to: Option<u64>) -> Result<Option<(i64, i64)>, &'static str> {
    match (from, to) {
        (None, None) => Ok(None),
        (Some(from), Some(to)) if from < to && i64::try_from(to).is_ok() => {
            Ok(Some((to_i64(from), to_i64(to))))
        }
        _ => Err("from and to must be supplied together as a valid timestamp range"),
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrafficQuery {
    from: Option<u64>,
    to: Option<u64>,
    group_by: Option<String>,
    limit: Option<u32>,
    offset: Option<u64>,
    scope: Option<String>,
    direction: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InsightQuery {
    from: Option<u64>,
    to: Option<u64>,
    limit: Option<u32>,
}

pub(crate) use crate::insights::InsightWindow;

fn parse_insight_window(
    query: Result<Query<InsightQuery>, QueryRejection>,
) -> Result<InsightWindow, Box<Response>> {
    let Query(query) = query.map_err(|error| {
        Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            &error.body_text(),
        ))
    })?;
    let to = query.to.unwrap_or_else(now_ms);
    let from = query
        .from
        .unwrap_or_else(|| to.saturating_sub(DEFAULT_INSIGHT_WINDOW_MS));
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if from >= to || to.saturating_sub(from) > MAX_INSIGHT_WINDOW_MS {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            "insight range must be ordered and no longer than 30 days",
        )));
    }
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "limit must be between 1 and 200",
        )));
    }
    Ok(InsightWindow { from, to, limit })
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlowQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    search: Option<String>,
    client: Option<String>,
    application: Option<String>,
    organization: Option<String>,
    detected_protocol: Option<String>,
    domain: Option<String>,
    ip: Option<String>,
    protocol: Option<String>,
    port: Option<u16>,
    direction: Option<String>,
    scope: Option<String>,
    path_type: Option<String>,
    nat: Option<String>,
    from: Option<u64>,
    to: Option<u64>,
    sort: Option<String>,
    order: Option<String>,
}

#[derive(Clone, Debug)]
struct FlowCursor {
    sort_value: i64,
    id: String,
}

struct FlowPageOptions {
    limit: u32,
    sort_column: &'static str,
    sort_name: &'static str,
    descending: bool,
    cursor: Option<FlowCursor>,
}

// The persistent page header needs no traffic history, flows, or aggregate scans.
async fn overview_status(State(state): State<CollectorState>) -> Response {
    let topology = state
        .realtime_snapshot()
        .gateway_health
        .as_ref()
        .and_then(|health| health.topology.as_ref())
        .map(|topology| json!({ "topology_mode": topology.topology_mode }));
    let inner = state.query();
    let gateway = if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        match clickhouse.client().query_json(
            "SELECT id, name, last_seen, agent_version FROM gateways FINAL ORDER BY created_at LIMIT 1 FORMAT JSON",
        ) {
            Ok(value) => value["data"].as_array().and_then(|rows| rows.first()).map(|row| {
                let last_seen = row["last_seen"].as_u64()
                    .or_else(|| row["last_seen"].as_str().and_then(|value| value.parse().ok()))
                    .unwrap_or(0);
                json!({ "id": row["id"], "name": row["name"], "last_seen": last_seen, "agent_version": row["agent_version"] })
            }),
            Err(error) => return storage_error(error),
        }
    } else {
        match inner
            .storage
            .connection()
            .query_row(
                "SELECT id, name, last_seen, agent_version FROM gateways ORDER BY created_at LIMIT 1",
                [],
                |row| {
                    Ok(json!({
                        "id": row.get::<_, String>(0)?,
                        "name": row.get::<_, String>(1)?,
                        "last_seen": to_u64(row.get::<_, i64>(2)?),
                        "agent_version": row.get::<_, String>(3)?,
                    }))
                },
            )
            .optional()
        {
            Ok(gateway) => gateway,
            Err(error) => return storage_error(error),
        }
    };
    let offline_after_ms = gateway_offline_after_ms();
    let gateway_status = gateway.as_ref().map_or("unenrolled", |gateway| {
        if now_ms().saturating_sub(gateway["last_seen"].as_u64().unwrap_or(0)) <= offline_after_ms {
            "online"
        } else {
            "offline"
        }
    });
    let gateway = gateway.map(|mut gateway| {
        gateway["offline_after_ms"] = json!(offline_after_ms);
        gateway
    });
    api_ok(json!({
        "gateway_status": gateway_status,
        "gateway": gateway,
        "controller_version": env!("CARGO_PKG_VERSION"),
        "topology": topology,
    }))
}

#[allow(clippy::too_many_lines)]
async fn overview(
    State(state): State<CollectorState>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    if let Err(response) = Page::from_query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }) {
        return *response;
    }
    let snapshot = state.realtime_snapshot();
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.overview(&inner, &snapshot, query.summary)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let realtime = if query.summary {
            snapshot.summary(true)
        } else {
            serde_json::to_value(&snapshot).unwrap_or(Value::Null)
        };
        let now = now_ms();
        let offline_after_ms = gateway_offline_after_ms();
        return clickhouse
            .query_overview(now, offline_after_ms, None)
            .map(|mut value| {
                let gateway_status = value["gateway_status"]
                    .as_str()
                    .unwrap_or("unenrolled")
                    .to_owned();
                let warning = capture_warning(&gateway_status, &snapshot);
                if let Some(gateway) = value["gateway"].as_object_mut() {
                    let health = snapshot.gateway_health.as_ref();
                    if let Some(health) = health {
                        gateway.insert("agent_version".to_owned(), json!(health.agent_version));
                        gateway.insert("kernel_version".to_owned(), json!(health.kernel_version));
                        gateway.insert("openwrt_version".to_owned(), json!(health.openwrt_version));
                    }
                    gateway.insert(
                        "offloading_status".to_owned(),
                        json!(
                            health.map_or("unknown", |value| value.hardware_flow_offload.as_str())
                        ),
                    );
                    gateway.insert(
                        "capture_interface".to_owned(),
                        json!(health.map_or("", |value| value.capture_interface.as_str())),
                    );
                    gateway.insert(
                        "capture_interfaces".to_owned(),
                        json!(
                            health.map_or_else(Vec::new, |value| value.capture_interfaces.clone())
                        ),
                    );
                    gateway.insert(
                        "interface_counter_sanity".to_owned(),
                        json!(
                            health
                                .map_or("unknown", |value| value.interface_counter_sanity.as_str())
                        ),
                    );
                    gateway.insert(
                        "interface_delta_bytes".to_owned(),
                        json!(health.map_or(0, |value| value.interface_delta_bytes)),
                    );
                    gateway.insert(
                        "flow_delta_bytes".to_owned(),
                        json!(health.map_or(0, |value| value.flow_delta_bytes)),
                    );
                    gateway.insert("capture_warning".to_owned(), json!(warning));
                    gateway.insert("offline_after_ms".to_owned(), json!(offline_after_ms));
                }
                json!({
                    "gateway_status": gateway_status,
                    "gateway": value["gateway"].clone(),
                    "realtime": realtime,
                    "last_24_hours": {
                        "upload_bytes": value["traffic_total_upload_bytes_24h"].clone(),
                        "download_bytes": value["traffic_total_download_bytes_24h"].clone(),
                    },
                    "device_count": value["devices"].clone(),
                    "application_count": value["applications"].clone(),
                })
            })
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn capture_warning(
    gateway_status: &str,
    snapshot: &crate::realtime::RealtimeSnapshot,
) -> Option<String> {
    if gateway_status == "offline" {
        return Some("No gateway telemetry has arrived within the offline threshold".to_owned());
    }
    let Some(health) = snapshot.gateway_health.as_ref() else {
        return Some("Capture health telemetry has not been reported".to_owned());
    };
    let mut reasons = Vec::new();
    if health.hardware_flow_offload == "enabled" {
        reasons.push("hardware flow offloading is enabled".to_owned());
    }
    if health.dropped_batches > 0 {
        reasons.push(format!(
            "{} dropped telemetry batches",
            health.dropped_batches
        ));
    }
    if health.dns_dropped_events > 0 {
        reasons.push(format!("{} dropped DNS events", health.dns_dropped_events));
    }
    if health.protocol_probe_dropped_events > 0 {
        reasons.push(format!(
            "{} dropped protocol probe events",
            health.protocol_probe_dropped_events
        ));
    }
    if health.interface_counter_sanity == "degraded" {
        reasons.push(format!(
            "interface counters exceeded captured flow deltas ({}B interface, {}B flows)",
            health.interface_delta_bytes, health.flow_delta_bytes
        ));
    }
    (!reasons.is_empty()).then(|| format!("Capture degraded: {}", reasons.join("; ")))
}

async fn traffic(
    State(state): State<CollectorState>,
    query: Result<Query<TrafficQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let page = match Page::parse(Ok(Query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }))) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let to = query.to.unwrap_or_else(now_ms);
    let from = query.from.unwrap_or_else(|| to.saturating_sub(DAY_MS));
    if from >= to || to > i64::MAX as u64 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            "from must be less than to and both timestamps must fit signed 64-bit milliseconds",
        );
    }
    let group_by = query.group_by.as_deref().unwrap_or("none");
    if !matches!(
        group_by,
        "none" | "client" | "application" | "category" | "protocol_l7" | "protocol_l4" | "protocol"
    ) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_group_by",
            "group_by must be one of none, client, application, category, protocol_l7, or protocol_l4",
        );
    }
    let normalized_group_by = if group_by == "protocol" {
        "protocol_l7"
    } else {
        group_by
    };
    let scope = match traffic_scope(query.scope.as_deref().unwrap_or("internet")) {
        Ok(value) => value,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_scope", message),
    };
    let direction = match traffic_direction(query.direction.as_deref().unwrap_or("both")) {
        Ok(value) => value,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_direction", message),
    };
    traffic_breakdown(
        &state,
        from,
        to,
        normalized_group_by,
        page,
        scope,
        direction,
    )
}

fn traffic_breakdown(
    state: &CollectorState,
    from: u64,
    to: u64,
    group_by: &str,
    page: Page,
    scope: Option<i64>,
    direction: Option<i64>,
) -> Response {
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.traffic(&inner, (from, to), group_by, page, scope, direction)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let duration = to.saturating_sub(from);
        let bucket_ms = duration.div_ceil(180).max(60_000).div_ceil(60_000) * 60_000;
        return clickhouse
            .query_traffic_breakdown(
                from,
                to,
                group_by,
                page.limit,
                page.offset,
                scope,
                direction,
                bucket_ms,
            )
            .map(|mut data| {
                if group_by == "application" {
                    if let Some(items) = data["breakdown"].as_array_mut() {
                        for item in items {
                            let id = item["id"].as_str().unwrap_or("unknown");
                            let metadata = inner.classifier.application_metadata(id);
                            if let Some(object) = item.as_object_mut() {
                                object.insert(
                                    "name".to_owned(),
                                    json!(metadata.as_ref().map(|value| value.name.clone())),
                                );
                                object.insert("icon".to_owned(), icon_json(metadata));
                            }
                        }
                    }
                }
                data
            })
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn traffic_scope(value: &str) -> Result<Option<i64>, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "all" => Ok(None),
        "internet" => Ok(Some(netqmon_protocol::v1::FlowScope::Internet as i64)),
        "internal" => Ok(Some(netqmon_protocol::v1::FlowScope::Internal as i64)),
        "tunnel" => Ok(Some(netqmon_protocol::v1::FlowScope::Tunnel as i64)),
        _ => Err("scope must be one of internet, internal, tunnel, or all"),
    }
}

fn traffic_direction(value: &str) -> Result<Option<i64>, &'static str> {
    match value.to_ascii_lowercase().as_str() {
        "both" => Ok(None),
        "upload" => Ok(Some(netqmon_protocol::v1::Direction::Upload as i64)),
        "download" => Ok(Some(netqmon_protocol::v1::Direction::Download as i64)),
        _ => Err("direction must be one of both, upload, or download"),
    }
}

#[cfg(feature = "storage-v2")]
fn query_scope_name(value: Option<i64>) -> &'static str {
    match value {
        Some(value) if value == netqmon_protocol::v1::FlowScope::Internet as i64 => "internet",
        Some(value) if value == netqmon_protocol::v1::FlowScope::Internal as i64 => "internal",
        Some(value) if value == netqmon_protocol::v1::FlowScope::Tunnel as i64 => "tunnel",
        _ => "all",
    }
}

#[cfg(feature = "storage-v2")]
fn query_direction_name(value: Option<i64>) -> &'static str {
    match value {
        Some(value) if value == netqmon_protocol::v1::Direction::Upload as i64 => "upload",
        Some(value) if value == netqmon_protocol::v1::Direction::Download as i64 => "download",
        _ => "both",
    }
}

async fn clients(
    State(state): State<CollectorState>,
    query: Result<Query<WindowPageQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let page = match Page::from_query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let window = match query_window(query.from, query.to) {
        Ok(window) => window,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_time_range", message),
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.clients(&inner, page, window));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let query = match window {
            Some((from, to)) => {
                clickhouse.query_clients_in_range(page.limit, page.offset, from, to)
            }
            None => clickhouse.query_clients(page.limit, page.offset),
        };
        return query.map_or_else(storage_error, |(items, total)| page_ok(items, page, total));
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn client_detail(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    if let Err(response) = Page::parse(query) {
        return *response;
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
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.client_detail(&inner, id));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return match clickhouse.query_client_detail(id) {
            Ok(Some(value)) => api_ok(value),
            Ok(None) => api_error(StatusCode::NOT_FOUND, "not_found", "client was not found"),
            Err(error) => storage_error(error),
        };
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateClientRequest {
    #[serde(default, deserialize_with = "deserialize_client_update")]
    name: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_client_update")]
    device_type: Option<Option<String>>,
}

// Missing fields leave a setting unchanged; explicit null clears it.
fn deserialize_client_update<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

async fn update_client_info(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
    Json(payload): Json<UpdateClientRequest>,
) -> Response {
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

    let display_name = payload.name.as_ref().map(|opt| opt.as_deref());
    let device_type = payload.device_type.as_ref().map(|opt| opt.as_deref());

    let updated = {
        let inner = state.lock();
        inner.storage.update_client(id, display_name, device_type)
    };
    match updated {
        Ok(true) => {
            #[cfg(feature = "storage-v2")]
            if let Some(v2) = &state.v2_queries {
                let inner = state.query();
                return store::serve(v2, |queries| queries.client_detail_after_update(&inner, id));
            }
            let inner = state.lock();
            if let Some(clickhouse) = inner.storage.clickhouse_storage() {
                match clickhouse.query_client_detail(id) {
                    Ok(Some(value)) => api_ok(value),
                    Ok(None) => api_ok(json!({ "id": id })),
                    Err(error) => storage_error(error),
                }
            } else {
                storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
            }
        }
        Ok(false) => api_error(StatusCode::NOT_FOUND, "not_found", "client was not found"),
        Err(error) => storage_error(error),
    }
}

async fn client_related(
    State(state): State<CollectorState>,
    Path((id, relation)): Path<(String, String)>,
    query: Result<Query<RelatedQuery>, QueryRejection>,
) -> Response {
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
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let page = match Page::parse(Ok(Query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }))) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let to = query.to.unwrap_or_else(now_ms);
    let from = query.from.unwrap_or_else(|| to.saturating_sub(DAY_MS));
    if from >= to {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            "from must be less than to",
        );
    }
    let scope = match traffic_scope(query.scope.as_deref().unwrap_or("internet")) {
        Ok(value) => value,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_scope", message),
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.client_related(&inner, id, &relation, page, (from, to), scope)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        if !matches!(
            relation.as_str(),
            "traffic" | "applications" | "domains" | "destinations" | "flows"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "client relation was not found",
            );
        }
        return clickhouse
            .query_client_related(id, &relation, from, to, scope, page.limit, page.offset)
            .map(|mut value| {
                if let Some(items) = value.as_array_mut() {
                    if matches!(relation.as_str(), "applications" | "flows") {
                        for item in items {
                            let app = item["application_id"]
                                .as_str()
                                .or_else(|| item["application"].as_str())
                                .unwrap_or("unknown");
                            let metadata = inner.classifier.application_metadata(app);
                            if relation == "applications" {
                                if let Some(object) = item.as_object_mut() {
                                    object.insert(
                                        "name".to_owned(),
                                        json!(metadata.as_ref().map(|value| value.name.clone())),
                                    );
                                    object.insert("icon".to_owned(), icon_json(metadata));
                                }
                            } else if let Some(object) = item.as_object_mut() {
                                object.insert(
                                    "application_name".to_owned(),
                                    json!(metadata.as_ref().map(|value| value.name.clone())),
                                );
                                object.insert("icon".to_owned(), icon_json(metadata));
                            }
                        }
                    }
                }
                value
            })
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn applications(
    State(state): State<CollectorState>,
    query: Result<Query<ApplicationListQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let page = match Page::from_query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let window = match query_window(query.from, query.to) {
        Ok(window) => window,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_time_range", message),
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.applications(&inner, page, window, query.summary)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return clickhouse
            .query_applications_for_window(page.limit, page.offset, window)
            .map(|(mut items, total)| {
                for item in &mut items {
                    let application_id = item["application_id"].as_str().unwrap_or("unknown");
                    let application = inner.classifier.application_metadata(application_id);
                    let organization_id = normalized_application_organization_id(
                        item["organization_id"].as_str(),
                        application
                            .as_ref()
                            .and_then(|metadata| metadata.organization_id.as_deref()),
                    );
                    let organization = organization_id
                        .as_deref()
                        .and_then(|id| inner.classifier.organization_metadata(id));
                    if let Some(object) = item.as_object_mut() {
                        object.insert(
                            "name".to_owned(),
                            json!(application.as_ref().map(|value| value.name.clone())),
                        );
                        object.insert("icon".to_owned(), icon_json(application));
                        object.insert("organization_id".to_owned(), json!(organization_id));
                        object.insert(
                            "organization_name".to_owned(),
                            json!(organization.as_ref().map(|value| value.name.clone())),
                        );
                    }
                }
                page_ok(items, page, total)
            })
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

#[cfg(feature = "storage-v2")]
fn enrich_application_row(item: &mut Value, inner: &crate::QueryContext<'_>) {
    let Some(object) = item.as_object_mut() else {
        return;
    };
    let application_id = object
        .get("application_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let application_metadata = inner.classifier.application_metadata(&application_id);
    let persisted_organization_id = object
        .remove("_persisted_organization_id")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let organization_id = if matches!(application_id.as_str(), "unknown" | "protocol-only")
        || application_id.starts_with(PROTOCOL_APPLICATION_PREFIX)
    {
        None
    } else {
        normalized_application_organization_id(
            persisted_organization_id.as_deref(),
            application_metadata
                .as_ref()
                .and_then(|metadata| metadata.organization_id.as_deref()),
        )
    };
    let organization_metadata = organization_id
        .as_deref()
        .filter(|id| !id.is_empty() && *id != "unknown")
        .and_then(|id| inner.classifier.organization_metadata(id));
    object.insert(
        "name".to_owned(),
        json!(
            application_metadata
                .as_ref()
                .map(|metadata| metadata.name.clone())
        ),
    );
    object.insert("organization_id".to_owned(), json!(organization_id));
    object.insert(
        "organization_name".to_owned(),
        json!(
            organization_metadata
                .as_ref()
                .map(|metadata| metadata.name.clone())
        ),
    );
    object.insert("icon".to_owned(), icon_json(application_metadata));
}

fn normalized_application_organization_id(
    current: Option<&str>,
    fallback: Option<&str>,
) -> Option<String> {
    current
        .filter(|id| !id.is_empty() && *id != "unknown")
        .or_else(|| fallback.filter(|id| !id.is_empty() && *id != "unknown"))
        .map(str::to_owned)
}

async fn organizations(
    State(state): State<CollectorState>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    let page = match Page::parse(query) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.flow_groups(&inner, page, true));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return clickhouse
            .query_flow_groups("organization_id", page.limit, page.offset)
            .map(|(mut items, total)| {
                for item in &mut items {
                    let id = item["id"].as_str().unwrap_or("unknown").to_owned();
                    let metadata = inner.classifier.organization_metadata(&id);
                    if let Some(object) = item.as_object_mut() {
                        object.insert(
                            "name".to_owned(),
                            json!(metadata_name(metadata.as_ref(), &id)),
                        );
                        object.insert("icon".to_owned(), icon_json(metadata));
                    }
                }
                page_ok(items, page, total)
            })
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn protocols(
    State(state): State<CollectorState>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    let page = match Page::parse(query) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.flow_groups(&inner, page, false));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return clickhouse
            .query_flow_groups("protocol_id", page.limit, page.offset)
            .map(|(items, total)| page_ok(items, page, total))
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn application_detail(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
    query: Result<Query<ApplicationDetailQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    if let Err(response) = Page::parse(Ok(Query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }))) {
        return *response;
    }
    let window = match query_window(query.from, query.to) {
        Ok(window) => window,
        Err(message) => return api_error(StatusCode::BAD_REQUEST, "invalid_time_range", message),
    };
    if !valid_application_identifier(&id) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_application_id",
            "application id contains unsupported characters",
        );
    }
    if query
        .category
        .as_deref()
        .is_some_and(|value| !valid_identifier(value))
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_category_id",
            "category id contains unsupported characters",
        );
    }
    let category = query.category.as_deref();
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.application_detail(&inner, &id, category, window)
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return match clickhouse.query_application_detail(&id, category, window) {
            Ok(Some(mut value)) => {
                let organization_id = value["organization_id"].as_str().unwrap_or("unknown");
                let organization = (organization_id != "unknown")
                    .then(|| inner.classifier.organization_metadata(organization_id))
                    .flatten();
                let application = inner.classifier.application_metadata(&id);
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "name".to_owned(),
                        json!(application.as_ref().map(|metadata| metadata.name.clone())),
                    );
                    object.insert(
                        "organization_name".to_owned(),
                        json!(organization.as_ref().map(|metadata| metadata.name.clone())),
                    );
                    object.insert("icon".to_owned(), icon_json(application));
                }
                api_ok(value)
            }
            Ok(None) => api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "application was not found",
            ),
            Err(error) => storage_error(error),
        };
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelatedQuery {
    from: Option<u64>,
    to: Option<u64>,
    limit: Option<u32>,
    offset: Option<u64>,
    all: Option<bool>,
    scope: Option<String>,
    category: Option<String>,
}

async fn application_related(
    State(state): State<CollectorState>,
    Path((id, relation)): Path<(String, String)>,
    query: Result<Query<RelatedQuery>, QueryRejection>,
) -> Response {
    if !valid_application_identifier(&id) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_application_id",
            "application id contains unsupported characters",
        );
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    if query
        .category
        .as_deref()
        .is_some_and(|value| !valid_identifier(value))
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_category_id",
            "category id contains unsupported characters",
        );
    }
    let page = match Page::parse(Ok(Query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }))) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    let to = query.to.unwrap_or_else(now_ms);
    let from = query.from.unwrap_or_else(|| to.saturating_sub(DAY_MS));
    if from >= to {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_time_range",
            "from must be less than to",
        );
    }
    let inner = state.query();
    let category = query.category.as_deref();
    let include_all =
        query.all.unwrap_or(false) && matches!(relation.as_str(), "domains" | "destinations");
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.application_related(
                &inner,
                &id,
                category,
                &relation,
                page,
                (from, to),
                include_all,
            )
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        if !matches!(
            relation.as_str(),
            "traffic" | "clients" | "domains" | "destinations" | "flows"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "application relation was not found",
            );
        }
        return clickhouse
            .query_application_related(
                &id,
                category,
                &relation,
                from,
                to,
                page.limit,
                page.offset,
                include_all,
            )
            .map(|mut value| {
                if relation == "flows" {
                    if let Some(items) = value.as_array_mut() {
                        let metadata = inner.classifier.application_metadata(&id);
                        for item in items {
                            if let Some(object) = item.as_object_mut() {
                                object.insert(
                                    "application_name".to_owned(),
                                    json!(metadata.as_ref().map(|value| value.name.clone())),
                                );
                                object.insert("icon".to_owned(), icon_json(metadata.clone()));
                            }
                        }
                    }
                }
                value
            })
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn domains(
    State(state): State<CollectorState>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    let page = match Page::parse(query) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.domains(page));
    }
    let inner = state.query();
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return clickhouse
            .query_domains(page.limit, page.offset)
            .map(|(items, total)| page_ok(items, page, total))
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn destinations(
    State(state): State<CollectorState>,
    query: Result<Query<DestinationQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let page = match Page::parse(Ok(Query(PageQuery {
        limit: query.limit,
        offset: query.offset,
    }))) {
        Ok(page) => page,
        Err(response) => return *response,
    };
    if query.from.is_some() != query.to.is_some() {
        return incomplete_window();
    }
    if let (Some(from), Some(to)) = (query.from, query.to) {
        if from >= to {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_time_range",
                "from must be less than to",
            );
        }
    }
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return match query_window(query.from, query.to) {
            Ok(window) => store::serve(v2, |queries| {
                queries.destinations(&inner, page, window, query.lang.as_deref())
            }),
            Err(message) => api_error(StatusCode::BAD_REQUEST, "invalid_time_range", message),
        };
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let window = match (query.from, query.to) {
            (Some(from), Some(to)) => Some((to_i64(from), to_i64(to))),
            _ => None,
        };
        return clickhouse
            .query_destination_details(page.limit, page.offset, window)
            .map(|(mut items, total)| {
                for item in &mut items {
                    let remote_ip = item["remote_ip"].as_str().unwrap_or_default();
                    let geo = remote_ip
                        .parse::<IpAddr>()
                        .ok()
                        .and_then(|ip| {
                            match inner
                                .geo_provider
                                .lookup_with_lang(ip, query.lang.as_deref())
                            {
                                Ok(record) => record,
                                Err(error) => {
                                    tracing::warn!(%ip, %error, "Geo lookup failed");
                                    None
                                }
                            }
                        })
                        .unwrap_or_default();
                    let application_id = item["application_id"].as_str().map(ToOwned::to_owned);
                    let metadata = application_id
                        .as_deref()
                        .filter(|id| !id.is_empty() && *id != "unknown")
                        .and_then(|id| inner.classifier.application_metadata(id));
                    if let Some(object) = item.as_object_mut() {
                        object.remove("application_id");
                        object.insert("application".to_owned(), json!(application_id));
                        object.insert(
                            "application_name".to_owned(),
                            json!(metadata.as_ref().map(|value| value.name.clone())),
                        );
                        object.insert("country_code".to_owned(), json!(geo.country_code));
                        object.insert("country_name".to_owned(), json!(geo.country_name));
                        object.insert("region".to_owned(), json!(geo.region));
                        object.insert("city".to_owned(), json!(geo.city));
                        object.insert("latitude".to_owned(), json!(geo.latitude));
                        object.insert("longitude".to_owned(), json!(geo.longitude));
                        object.insert("asn".to_owned(), json!(geo.asn));
                        object.insert("organization".to_owned(), json!(geo.organization));
                    }
                }
                page_ok(items, page, total)
            })
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

#[cfg(feature = "storage-v2")]
#[allow(clippy::too_many_arguments)]
fn build_destination_row(
    address: &[u8],
    upload_bytes: i64,
    download_bytes: i64,
    packets: i64,
    flow_count: i64,
    last_seen: i64,
    domain: Option<String>,
    client_count: i64,
    application_id: Option<String>,
    inner: &crate::QueryContext<'_>,
    lang: Option<&str>,
) -> Value {
    let remote_ip = format_ip(address);
    let geo = remote_ip
        .parse::<IpAddr>()
        .ok()
        .and_then(|ip| match inner.geo_provider.lookup_with_lang(ip, lang) {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(%ip, %error, "Geo lookup failed");
                None
            }
        })
        .unwrap_or_default();
    let application_metadata = application_id
        .as_deref()
        .filter(|id| !id.is_empty() && *id != "unknown")
        .and_then(|id| inner.classifier.application_metadata(id));
    json!({
        "remote_ip": remote_ip,
        "upload_bytes": upload_bytes,
        "download_bytes": download_bytes,
        "packets": packets,
        "flow_count": flow_count,
        "last_seen": last_seen,
        "domain": domain,
        "client_count": client_count,
        "application": application_id,
        "application_name": application_metadata
            .as_ref()
            .map(|metadata| metadata.name.clone()),
        "country_code": geo.country_code,
        "country_name": geo.country_name,
        "region": geo.region,
        "city": geo.city,
        "latitude": geo.latitude,
        "longitude": geo.longitude,
        "asn": geo.asn,
        "organization": geo.organization,
    })
}

async fn geo_summary(
    State(state): State<CollectorState>,
    query: Result<Query<GeoQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    if query.from.is_some() != query.to.is_some() {
        return incomplete_window();
    }
    if let (Some(from), Some(to)) = (query.from, query.to) {
        if from >= to {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_time_range",
                "from must be less than to",
            );
        }
    }
    let inner = state.query();
    if !inner.geo_provider.is_enabled() {
        return api_ok(json!({
            "enabled": false,
            "top_countries": [],
            "top_asns": [],
            "country_distribution": [],
        }));
    }
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return match query_window(query.from, query.to) {
            Ok(window) => store::serve(v2, |queries| {
                queries.geo(&inner, window, query.lang.as_deref())
            }),
            Err(message) => api_error(StatusCode::BAD_REQUEST, "invalid_time_range", message),
        };
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let mut accumulator = geo_accumulator::GeoAccumulator::new();
        return clickhouse
            .visit_geo_traffic(query.from, query.to, |address, bytes| {
                accumulate_geo_value(
                    &inner,
                    &mut accumulator,
                    address,
                    bytes,
                    query.lang.as_deref(),
                )
                .map_err(Into::into)
            })
            .and_then(|()| accumulator.finish().map_err(Into::into))
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn incomplete_window() -> Response {
    api_error(
        StatusCode::BAD_REQUEST,
        "invalid_time_range",
        "from and to must be supplied together",
    )
}

async fn insights(
    State(state): State<CollectorState>,
    query: Result<Query<InsightQuery>, QueryRejection>,
) -> Response {
    let window = match parse_insight_window(query) {
        Ok(window) => window,
        Err(response) => return *response,
    };
    let snapshot = state.realtime_snapshot();
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.insights(
                &inner,
                &snapshot,
                window,
                crate::insights::collector_lag_threshold_ms(),
                crate::insights::high_upload_threshold_bytes(),
            )
        });
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return crate::insights::detect_clickhouse(
            clickhouse.client(),
            &snapshot,
            window,
            crate::insights::collector_lag_threshold_ms(),
            crate::insights::high_upload_threshold_bytes(),
        )
        .map(|items| serde_json::to_value(items).unwrap_or(Value::Array(Vec::new())))
        .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn accumulate_geo_value(
    inner: &crate::QueryContext<'_>,
    accumulator: &mut geo_accumulator::GeoAccumulator,
    address: Vec<u8>,
    bytes: u64,
    lang: Option<&str>,
) -> rusqlite::Result<()> {
    let record = format_ip(&address).parse::<IpAddr>().ok().and_then(|ip| {
        match inner.geo_provider.lookup_with_lang(ip, lang) {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(%ip, %error, "Geo lookup failed");
                None
            }
        }
    });
    let Some(record) = record else {
        accumulator.add_unknown(bytes);
        return Ok(());
    };
    if let Some(code) = record.country_code {
        let name = record.country_name.unwrap_or_else(|| code.clone());
        accumulator.add_country(code, name, bytes)?;
    } else {
        accumulator.add_unknown(bytes);
    }
    if let Some(asn) = record.asn {
        let organization = record
            .organization
            .unwrap_or_else(|| "Unknown organization".to_owned());
        accumulator.add_asn(asn, organization, bytes)?;
    }
    Ok(())
}

fn geo_summary_value(
    countries: HashMap<(String, String), u64>,
    asns: HashMap<(u32, String), u64>,
    unknown_bytes: u64,
) -> Value {
    let mut country_items = countries
        .into_iter()
        .map(|((country_code, country_name), bytes)| {
            json!({
                "country_code": country_code,
                "country_name": country_name,
                "bytes": bytes,
            })
        })
        .collect::<Vec<_>>();
    country_items.sort_by(|left, right| {
        right["bytes"]
            .as_u64()
            .cmp(&left["bytes"].as_u64())
            .then_with(|| {
                left["country_code"]
                    .as_str()
                    .cmp(&right["country_code"].as_str())
            })
    });
    let top_countries = country_items.iter().take(5).cloned().collect::<Vec<_>>();
    let visible_country_count = if unknown_bytes > 0 { 4 } else { 5 };
    let mut distribution = country_items
        .iter()
        .take(visible_country_count)
        .cloned()
        .collect::<Vec<_>>();
    if country_items.len() > visible_country_count {
        let other_bytes = country_items[visible_country_count..]
            .iter()
            .filter_map(|item| item["bytes"].as_u64())
            .fold(0_u64, u64::saturating_add);
        distribution.push(json!({
            "country_code": "other",
            "country_name": "Other",
            "bytes": other_bytes,
        }));
    }
    if unknown_bytes > 0 {
        distribution.push(json!({
            "country_code": "unknown",
            "country_name": "Unknown",
            "bytes": unknown_bytes,
        }));
    }
    distribution.sort_by(|left, right| right["bytes"].as_u64().cmp(&left["bytes"].as_u64()));
    let mut asn_items = asns
        .into_iter()
        .map(|((asn, organization), bytes)| {
            json!({
                "asn": asn,
                "organization": organization,
                "bytes": bytes,
            })
        })
        .collect::<Vec<_>>();
    asn_items.sort_by(|left, right| {
        right["bytes"]
            .as_u64()
            .cmp(&left["bytes"].as_u64())
            .then_with(|| left["asn"].as_u64().cmp(&right["asn"].as_u64()))
    });
    json!({
        "enabled": true,
        "top_countries": top_countries,
        "top_asns": asn_items.into_iter().take(5).collect::<Vec<_>>(),
        "country_distribution": distribution,
    })
}

async fn flows(
    State(state): State<CollectorState>,
    query: Result<Query<FlowQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid_query", &error.body_text());
        }
    };
    let options = match parse_flow_page_options(&query) {
        Ok(options) => options,
        Err(response) => return *response,
    };
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| queries.flows(&inner, &query, &options));
    }
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        if let Err(name) = validate_flow_filters(&query) {
            return flow_query_error(name);
        }
        return query_flow_page_clickhouse(clickhouse, &inner.classifier, &query, &options)
            .map(|(items, next_cursor)| {
                Json(json!({
                    "schema_version": SCHEMA_VERSION,
                    "data": items,
                    "pagination": {
                        "limit": options.limit,
                        "next_cursor": next_cursor,
                        "sort": options.sort_name,
                        "order": if options.descending { "desc" } else { "asc" },
                    }
                }))
                .into_response()
            })
            .unwrap_or_else(storage_error);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn parse_flow_page_options(query: &FlowQuery) -> Result<FlowPageOptions, Box<Response>> {
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "limit must be between 1 and 200",
        )));
    }
    let (sort_column, sort_name) = match query.sort.as_deref().unwrap_or("last_seen") {
        "last_seen" => ("f.last_seen_at", "last_seen"),
        "started" => ("f.started_at", "started"),
        "download" => ("f.download_bytes", "download"),
        "upload" => ("f.upload_bytes", "upload"),
        "duration" => (
            "(COALESCE(f.ended_at, f.last_seen_at) - f.started_at)",
            "duration",
        ),
        _ => {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_sort",
                "sort must be one of last_seen, started, download, upload, or duration",
            )));
        }
    };
    let descending = match query.order.as_deref().unwrap_or("desc") {
        "desc" => true,
        "asc" => false,
        _ => {
            return Err(Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_sort",
                "order must be asc or desc",
            )));
        }
    };
    let cursor = query
        .cursor
        .as_deref()
        .map(parse_flow_cursor)
        .transpose()
        .map_err(|message| {
            Box::new(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_cursor",
                message,
            ))
        })?;
    Ok(FlowPageOptions {
        limit,
        sort_column,
        sort_name,
        descending,
        cursor,
    })
}

fn query_flow_page_clickhouse(
    clickhouse: &netqmon_storage::ClickHouseStorage,
    classifier: &crate::classifier::ClassifierHandle,
    query: &FlowQuery,
    options: &FlowPageOptions,
) -> netqmon_storage::StorageResult<(Vec<Value>, Option<String>)> {
    let mut clauses = Vec::new();
    if let Some(search) = non_empty(query.search.as_deref()) {
        if let Ok(ip) = search.parse::<IpAddr>() {
            let ip_hex = netqmon_storage::to_hex(&ip_bytes(ip));
            let ip_hex = clickhouse_quote(&ip_hex);
            clauses.push(format!(
                "(f.client_ip = '{ip_hex}' OR f.remote_ip = '{ip_hex}')"
            ));
        } else {
            let pattern = clickhouse_quote(&format!("%{}%", search.to_lowercase()));
            clauses.push(format!(
                "(lower(coalesce(f.domain, '')) LIKE '{pattern}' OR lower(coalesce(f.application_id, '')) LIKE '{pattern}' OR lower(coalesce(d.display_name, d.hostname, '')) LIKE '{pattern}' OR lower(coalesce(d.mac, '')) LIKE '{pattern}')"
            ));
        }
    }
    if let Some(client) = non_empty(query.client.as_deref()) {
        if let Ok(id) = client.parse::<i64>() {
            clauses.push(format!("f.device_id = {id}"));
        } else if let Ok(ip) = client.parse::<IpAddr>() {
            let ip_hex = clickhouse_quote(&netqmon_storage::to_hex(&ip_bytes(ip)));
            clauses.push(format!("f.client_ip = '{ip_hex}'"));
        } else {
            let pattern = clickhouse_quote(&format!(
                "%{}%",
                client.to_lowercase().replace([':', '-'], "")
            ));
            clauses.push(format!(
                "(lower(coalesce(d.display_name, d.hostname, '')) LIKE '{pattern}' OR lower(coalesce(d.mac, '')) LIKE '{pattern}')"
            ));
        }
    }
    for (value, column) in [
        (query.application.as_deref(), "f.application_id"),
        (query.organization.as_deref(), "f.organization_id"),
        (query.detected_protocol.as_deref(), "f.protocol_id"),
    ] {
        if let Some(value) = non_empty(value) {
            clauses.push(format!(
                "lower(coalesce({column}, 'unknown')) = '{}'",
                clickhouse_quote(&value.to_lowercase())
            ));
        }
    }
    if let Some(domain) = non_empty(query.domain.as_deref()) {
        clauses.push(format!(
            "lower(coalesce(f.domain, '')) LIKE '{}'",
            clickhouse_quote(&format!("%{}%", domain.to_lowercase()))
        ));
    }
    if let Some(ip) = non_empty(query.ip.as_deref()) {
        let ip = ip
            .parse::<IpAddr>()
            .expect("flow_filters validates IP filters");
        let ip_hex = clickhouse_quote(&netqmon_storage::to_hex(&ip_bytes(ip)));
        clauses.push(format!("f.remote_ip = '{ip_hex}'"));
    }
    if let Some(protocol) = non_empty(query.protocol.as_deref()) {
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "tcp" => 6,
            "udp" => 17,
            value => value
                .parse::<u8>()
                .expect("flow_filters validates protocols"),
        };
        clauses.push(format!("f.protocol = {protocol}"));
    }
    if let Some(port) = query.port {
        clauses.push(format!(
            "(f.client_port = {port} OR f.remote_port = {port})"
        ));
    }
    if let Some(direction) = non_empty(query.direction.as_deref()) {
        let direction = match direction.to_ascii_lowercase().as_str() {
            "unknown" => 0,
            "upload" => 1,
            "download" => 2,
            _ => unreachable!("flow_filters validates directions"),
        };
        clauses.push(format!("f.direction = {direction}"));
    }
    if let Some(scope) = non_empty(query.scope.as_deref()) {
        let scope = match scope.to_ascii_lowercase().as_str() {
            "internet" => netqmon_protocol::v1::FlowScope::Internet as i64,
            "internal" => netqmon_protocol::v1::FlowScope::Internal as i64,
            "tunnel" => netqmon_protocol::v1::FlowScope::Tunnel as i64,
            "unknown" => netqmon_protocol::v1::FlowScope::Unknown as i64,
            _ => unreachable!("flow_filters validates scopes"),
        };
        clauses.push(format!("f.scope = {scope}"));
    }
    if let Some(path_type) = non_empty(query.path_type.as_deref()) {
        let path_type = match path_type.to_ascii_lowercase().as_str() {
            "forwarded" => netqmon_protocol::v1::PathType::Forwarded as i64,
            "internal" => netqmon_protocol::v1::PathType::Internal as i64,
            "tunnel" => netqmon_protocol::v1::PathType::Tunnel as i64,
            "unknown" => netqmon_protocol::v1::PathType::Unknown as i64,
            _ => unreachable!("flow_filters validates path types"),
        };
        clauses.push(format!("f.path_type = {path_type}"));
    }
    if let Some(nat) = non_empty(query.nat.as_deref()) {
        let nat = match nat.to_ascii_lowercase().as_str() {
            "none" => netqmon_protocol::v1::NatType::None as i64,
            "snat" => netqmon_protocol::v1::NatType::Snat as i64,
            "dnat" => netqmon_protocol::v1::NatType::Dnat as i64,
            "both" => netqmon_protocol::v1::NatType::Both as i64,
            "unknown" => netqmon_protocol::v1::NatType::Unknown as i64,
            _ => unreachable!("flow_filters validates NAT types"),
        };
        clauses.push(format!("f.nat = {nat}"));
    }
    if query.from.is_some() || query.to.is_some() {
        let from = to_i64(query.from.unwrap_or(0));
        let to = to_i64(query.to.unwrap_or_else(now_ms));
        clauses.push(format!(
            "f.last_seen_at >= {from} AND f.last_seen_at < {to}"
        ));
    }
    if let Some(cursor) = options.cursor.as_ref() {
        let comparison = if options.descending { "<" } else { ">" };
        clauses.push(format!(
            "({column} {comparison} {value} OR ({column} = {value} AND f.id > '{id}'))",
            column = options.sort_column,
            value = cursor.sort_value,
            id = clickhouse_quote(&cursor.id),
        ));
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let order = if options.descending { "DESC" } else { "ASC" };
    let limit = u64::from(options.limit) + 1;
    let sql = format!(
        "SELECT f.id, f.client_ip, f.client_port, f.remote_ip, f.remote_port, f.protocol,
                f.direction, f.domain, f.organization_id, f.application_id, f.category_id,
                f.traffic_role, f.protocol_id, f.organization_confidence, f.application_confidence,
                f.protocol_confidence, f.classification_confidence,
                f.classification_reason, f.classification_evidence_json, f.upload_bytes,
                f.download_bytes, f.packets, f.started_at, f.last_seen_at, f.ended_at,
                f.device_id, coalesce(d.display_name, d.hostname, '') AS client_name, d.mac,
                COALESCE(d.device_type_override, d.device_type) AS device_type, d.model, d.vendor, d.os_family,
                f.scope, f.path_type, f.nat, f.source_segment, f.destination_segment,
                {sort_column} AS cursor_value
         FROM flow_sessions AS f FINAL LEFT JOIN devices AS d FINAL ON d.id = f.device_id{where_clause}
         ORDER BY {sort_column} {order}, f.id ASC LIMIT {limit} FORMAT JSON",
        sort_column = options.sort_column,
    );
    let result = clickhouse.client().query_json(&sql)?;
    let mut items = result["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            let client_ip =
                netqmon_storage::from_hex(row["client_ip"].as_str().unwrap_or_default())
                    .unwrap_or_default();
            let remote_ip =
                netqmon_storage::from_hex(row["remote_ip"].as_str().unwrap_or_default())
                    .unwrap_or_default();
            let application = row["application_id"].as_str().unwrap_or("unknown");
            let organization = row["organization_id"].as_str().unwrap_or("unknown");
            let category = row["category_id"].as_str().unwrap_or("unknown");
            let traffic_role = row["traffic_role"].as_str().unwrap_or("unknown");
            let protocol_id = row["protocol_id"].as_str().unwrap_or("unknown");
            let application_metadata = classifier.application_metadata(application);
            let organization_metadata = classifier.organization_metadata(organization);
            let client_mac = netqmon_storage::from_hex(row["mac"].as_str().unwrap_or_default())
                .ok()
                .filter(|value| !value.is_empty())
                .map(|value| format_mac(&value));
            let number = |name: &str| {
                row[name]
                    .as_i64()
                    .or_else(|| row[name].as_str().and_then(|value| value.parse().ok()))
                    .unwrap_or(0)
            };
            let optional_number = |name: &str| {
                row.get(name).filter(|value| !value.is_null()).map(|value| {
                    value
                        .as_i64()
                        .or_else(|| value.as_str().and_then(|number| number.parse().ok()))
                        .unwrap_or(0)
                })
            };
            let decimal = |name: &str| {
                row[name]
                    .as_f64()
                    .or_else(|| row[name].as_str().and_then(|value| value.parse().ok()))
                    .unwrap_or(0.0)
            };
            json!({
                "id": row["id"].as_str().unwrap_or_default(),
                "client_ip": format_ip(&client_ip),
                "client_port": number("client_port"),
                "remote_ip": format_ip(&remote_ip),
                "remote_port": number("remote_port"),
                "protocol": number("protocol"),
                "direction": number("direction"),
                "domain": row["domain"].as_str(),
                "organization": organization,
                "organization_name": organization_metadata.as_ref().map(|value| value.name.clone()),
                "application": application,
                "application_name": application_metadata.as_ref().map(|value| value.name.clone()),
                "icon": icon_json(application_metadata),
                "category": category,
                "traffic_role": traffic_role,
                "protocol_id": protocol_id,
                "organization_confidence": decimal("organization_confidence"),
                "application_confidence": decimal("application_confidence"),
                "protocol_confidence": decimal("protocol_confidence"),
                "confidence": decimal("classification_confidence"),
                "reason": row["classification_reason"].as_str().unwrap_or("no matching rule"),
                "evidence": row["classification_evidence_json"].as_str().filter(|value| !value.is_empty()).unwrap_or("[]"),
                "upload_bytes": number("upload_bytes"),
                "download_bytes": number("download_bytes"),
                "packets": number("packets"),
                "started_at": number("started_at"),
                "last_seen": number("last_seen_at"),
                "ended_at": optional_number("ended_at"),
                "client_id": optional_number("device_id"),
                "client_name": row["client_name"].as_str().unwrap_or_default(),
                "client_mac": client_mac,
                "client_identity": {
                    "device_type": row["device_type"].as_str(),
                    "model": row["model"].as_str(),
                    "vendor": row["vendor"].as_str(),
                    "os_family": row["os_family"].as_str(),
                },
                "scope": flow_scope_name(number("scope") as i32),
                "path_type": flow_path_name(number("path_type") as i32),
                "nat": flow_nat_name(number("nat") as i32),
                "source_segment": row["source_segment"].as_str().unwrap_or_default(),
                "destination_segment": row["destination_segment"].as_str().unwrap_or_default(),
                "cursor_value": number("cursor_value"),
            })
        })
        .collect::<Vec<_>>();
    let has_more = items.len() > options.limit as usize;
    items.truncate(options.limit as usize);
    let next_cursor = has_more
        .then(|| flow_cursor_for(items.last().expect("extra row implies a non-empty page")));
    for item in &mut items {
        item.as_object_mut()
            .expect("flow result is an object")
            .remove("cursor_value");
    }
    Ok((items, next_cursor))
}

fn clickhouse_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

fn validate_flow_filters(query: &FlowQuery) -> Result<(), &'static str> {
    if let Some(ip) = non_empty(query.ip.as_deref()) {
        ip.parse::<IpAddr>().map_err(|_| "invalid_ip")?;
    }
    if let Some(protocol) = non_empty(query.protocol.as_deref()) {
        match protocol.to_ascii_lowercase().as_str() {
            "tcp" | "udp" => {}
            value => {
                value.parse::<u8>().map_err(|_| "invalid_protocol")?;
            }
        }
    }
    if let Some(direction) = non_empty(query.direction.as_deref())
        && !matches!(
            direction.to_ascii_lowercase().as_str(),
            "unknown" | "upload" | "download"
        )
    {
        return Err("invalid_direction");
    }
    if let Some(scope) = non_empty(query.scope.as_deref())
        && !matches!(
            scope.to_ascii_lowercase().as_str(),
            "internet" | "internal" | "tunnel" | "unknown"
        )
    {
        return Err("invalid_scope");
    }
    if let Some(path_type) = non_empty(query.path_type.as_deref())
        && !matches!(
            path_type.to_ascii_lowercase().as_str(),
            "forwarded" | "internal" | "tunnel" | "unknown"
        )
    {
        return Err("invalid_path_type");
    }
    if let Some(nat) = non_empty(query.nat.as_deref())
        && !matches!(
            nat.to_ascii_lowercase().as_str(),
            "none" | "snat" | "dnat" | "both" | "unknown"
        )
    {
        return Err("invalid_nat");
    }
    if query.from.is_some() || query.to.is_some() {
        let from = query.from.unwrap_or(0);
        let to = query.to.unwrap_or_else(now_ms);
        if from >= to || to > i64::MAX as u64 {
            return Err("invalid_time_range");
        }
    }
    Ok(())
}

fn flow_cursor_for(item: &Value) -> String {
    format!(
        "{}|{}",
        item["cursor_value"].as_i64().unwrap_or_default(),
        item["id"].as_str().unwrap_or_default()
    )
}

fn flow_scope_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::FlowScope::try_from(value) {
        Ok(netqmon_protocol::v1::FlowScope::Internet) => "internet",
        Ok(netqmon_protocol::v1::FlowScope::Internal) => "internal",
        Ok(netqmon_protocol::v1::FlowScope::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

fn flow_path_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::PathType::try_from(value) {
        Ok(netqmon_protocol::v1::PathType::Forwarded) => "forwarded",
        Ok(netqmon_protocol::v1::PathType::Internal) => "internal",
        Ok(netqmon_protocol::v1::PathType::Tunnel) => "tunnel",
        _ => "unknown",
    }
}

fn flow_nat_name(value: i32) -> &'static str {
    match netqmon_protocol::v1::NatType::try_from(value) {
        Ok(netqmon_protocol::v1::NatType::None) => "none",
        Ok(netqmon_protocol::v1::NatType::Snat) => "snat",
        Ok(netqmon_protocol::v1::NatType::Dnat) => "dnat",
        Ok(netqmon_protocol::v1::NatType::Both) => "both",
        _ => "unknown",
    }
}

fn flow_query_error(name: &str) -> Response {
    let (code, message) = match name {
        "invalid_ip" => ("invalid_ip", "ip must be a valid IPv4 or IPv6 address"),
        "invalid_protocol" => (
            "invalid_protocol",
            "protocol must be tcp, udp, or an IP protocol number",
        ),
        "invalid_direction" => (
            "invalid_direction",
            "direction must be upload, download, or unknown",
        ),
        "invalid_scope" => (
            "invalid_scope",
            "scope must be internet, internal, tunnel, or unknown",
        ),
        "invalid_path_type" => (
            "invalid_path_type",
            "path_type must be forwarded, internal, tunnel, or unknown",
        ),
        "invalid_nat" => (
            "invalid_nat",
            "nat must be none, snat, dnat, both, or unknown",
        ),
        "invalid_time_range" => ("invalid_time_range", "from must be less than to"),
        _ => ("invalid_query", "Flow query is invalid"),
    };
    api_error(StatusCode::BAD_REQUEST, code, message)
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn parse_flow_cursor(value: &str) -> Result<FlowCursor, &'static str> {
    let Some((sort_value, id)) = value.split_once('|') else {
        return Err("cursor is malformed");
    };
    let sort_value = sort_value
        .parse::<i64>()
        .map_err(|_| "cursor is malformed")?;
    if id.is_empty() {
        return Err("cursor is malformed");
    }
    Ok(FlowCursor {
        sort_value,
        id: id.to_owned(),
    })
}

#[cfg(feature = "storage-v2")]
fn query_clients(
    connection: &Connection,
    page: Page,
    _window: Option<(i64, i64)>,
    projected_traffic: Option<&str>,
    v2_last_traffic_seen: Option<&HashMap<i64, i64>>,
) -> rusqlite::Result<(Vec<Value>, u64)> {
    let total: i64 = scalar(connection, "SELECT COUNT(*) FROM devices", [])?;
    let traffic_json = projected_traffic.ok_or(rusqlite::Error::InvalidQuery)?;
    let last_traffic_seen_map = v2_last_traffic_seen.ok_or(rusqlite::Error::InvalidQuery)?;
    let sql = "WITH client_page AS (
             SELECT d.id AS device_id,
                    COALESCE(SUM(t.upload_bytes), 0) AS upload_bytes,
                    COALESCE(SUM(t.download_bytes), 0) AS download_bytes,
                    COALESCE(SUM(t.flow_count), 0) AS flow_count,
                    SUM(COALESCE(t.upload_bytes, 0) + COALESCE(t.download_bytes, 0)) AS sort_bytes
             FROM devices d LEFT JOIN (
                 SELECT value->>0 AS device_id, value->>1 AS upload_bytes,
                        value->>2 AS download_bytes, value->>3 AS flow_count
                 FROM json_each(?3)
             ) t ON t.device_id = d.id
             GROUP BY d.id ORDER BY sort_bytes DESC, d.id LIMIT ?1 OFFSET ?2
         )
         SELECT d.id, d.mac, COALESCE(d.display_name, d.hostname, ''), d.vendor,
                COALESCE(d.device_type_override, d.device_type), d.os_family, d.model, d.identity_confidence,
                COALESCE((SELECT json_group_array(json_object(
                    'source', e.source, 'field', e.field, 'value', e.value,
                    'confidence', e.confidence, 'first_seen', e.first_seen,
                    'last_seen', e.last_seen, 'hit_count', e.hit_count,
                    'metadata_json', e.metadata_json))
                  FROM device_evidence e WHERE e.gateway_id = d.gateway_id AND e.mac = d.mac), '[]'),
                d.vendor_confidence, d.device_type_confidence, d.os_confidence,
                d.model_confidence, d.private_mac, d.last_seen,
                CAST(NULL AS INTEGER),
                p.upload_bytes, p.download_bytes, p.flow_count,
                (SELECT ip FROM device_addresses a WHERE a.device_id = d.id
                 ORDER BY a.last_seen DESC, a.ip_version LIMIT 1),
                CASE WHEN (SELECT COUNT(*) FROM device_addresses a WHERE a.device_id=d.id)=1
                     THEN (SELECT application_id FROM device_addresses a WHERE a.device_id=d.id LIMIT 1)
                END,
                CASE WHEN (SELECT COUNT(*) FROM device_addresses a WHERE a.device_id=d.id)=1
                     THEN (SELECT application_confidence FROM device_addresses a WHERE a.device_id=d.id LIMIT 1)
                     ELSE 0 END,
                CASE WHEN (SELECT COUNT(*) FROM device_addresses a WHERE a.device_id=d.id)=1
                     THEN (SELECT application_source FROM device_addresses a WHERE a.device_id=d.id LIMIT 1)
                END, d.device_type_override, d.hostname
         FROM client_page p JOIN devices d ON d.id = p.device_id
         ORDER BY p.sort_bytes DESC, d.id";
    let mut statement = connection.prepare(sql)?;
    let map_row = |row: &Row<'_>| {
        let device_id: i64 = row.get(0)?;
        let mac: Vec<u8> = row.get(1)?;
        let ip = row
            .get::<_, Option<Vec<u8>>>(19)?
            .map(|value| format_ip(&value));
        let last_traffic_seen = last_traffic_seen_map.get(&device_id).copied();
        Ok(json!({
            "id": device_id,
            "mac": format_mac(&mac),
            "name": row.get::<_, String>(2)?,
            "vendor": row.get::<_, Option<String>>(3)?,
            "identity": device_identity_json(row, 3)?,
            "last_seen": row.get::<_, i64>(14)?,
            "last_traffic_seen": last_traffic_seen,
            "upload_bytes": row.get::<_, i64>(16)?,
            "download_bytes": row.get::<_, i64>(17)?,
            "flow_count": row.get::<_, i64>(18)?,
            "ip": ip,
            "self_host_application": row.get::<_, Option<String>>(20)?.map(|application_id| json!({
                "application_id": application_id,
                "confidence": row.get::<_, f64>(21).unwrap_or(0.0),
                "source": row.get::<_, Option<String>>(22).ok().flatten(),
                "role": "server",
            })),
            "hostname": row.get::<_, Option<String>>(24)?,
        }))
    };
    let values = [
        SqlValue::Integer(i64::from(page.limit)),
        SqlValue::Integer(to_i64(page.offset)),
        SqlValue::Text(traffic_json.to_owned()),
    ];
    let items = statement
        .query_map(rusqlite::params_from_iter(values), map_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((items, to_u64(total)))
}

async fn get_retention(State(state): State<CollectorState>) -> Response {
    let inner = state.query();
    let result = inner.storage.load_retention_policy();
    match result {
        Ok(policy) => api_ok(json!({
            "flow_sessions_days": policy.flow_sessions_days,
            "dns_days": policy.dns_days,
            "minute_days": policy.minute_days,
            "hour_days": policy.hour_days,
            "day_days": policy.day_days,
        })),
        Err(error) => storage_error(error),
    }
}

#[derive(Deserialize)]
#[allow(clippy::struct_field_names)]
struct RetentionUpdate {
    flow_sessions_days: u32,
    dns_days: u32,
    minute_days: u32,
    hour_days: u32,
    day_days: u32,
}

async fn put_retention(State(state): State<CollectorState>, body: Bytes) -> Response {
    let update: RetentionUpdate = match serde_json::from_slice(&body) {
        Ok(update) => update,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "request body must be valid JSON with flow_sessions_days, dns_days, minute_days, hour_days, day_days",
            );
        }
    };
    if update.minute_days == 0 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "minute_days must be at least 1",
        );
    }
    if update.hour_days != 0 && update.hour_days < update.minute_days {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "hour_days must be 0 (forever) or >= minute_days",
        );
    }
    if update.day_days != 0 && update.hour_days != 0 && update.day_days < update.hour_days {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "day_days must be 0 (forever) or >= hour_days",
        );
    }
    let policy = netqmon_storage::RetentionPolicy {
        flow_sessions_days: update.flow_sessions_days,
        dns_days: update.dns_days,
        minute_days: update.minute_days,
        hour_days: update.hour_days,
        day_days: update.day_days,
    };
    let mut inner = state.lock();
    match inner.storage.save_retention_policy(&policy, now_ms()) {
        Ok(()) => api_ok(json!({
            "flow_sessions_days": policy.flow_sessions_days,
            "dns_days": policy.dns_days,
            "minute_days": policy.minute_days,
            "hour_days": policy.hour_days,
            "day_days": policy.day_days,
        })),
        Err(error) => storage_error(error),
    }
}

async fn run_retention(State(state): State<CollectorState>) -> Response {
    let result = state.run_maintenance(true);
    match result {
        Ok(complete) => {
            if !complete {
                crate::schedule_retention_continuation(state);
            }
            api_ok(json!({ "status": if complete { "completed" } else { "in_progress" } }))
        }
        Err(error) => storage_error(error),
    }
}

async fn reload_rules(State(state): State<CollectorState>) -> Response {
    let classifier = state.lock().classifier.clone();
    match classifier.reload_rules() {
        Ok(stats) => {
            let mut payload =
                serde_json::to_value(&stats).expect("rule statistics serialize as JSON object");
            payload["reloaded_at"] = json!(now_ms());
            api_ok(payload)
        }
        Err(error) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "classifier_unavailable",
            &error,
        ),
    }
}

async fn diagnostics(State(state): State<CollectorState>) -> Response {
    let topology = state
        .realtime_snapshot()
        .gateway_health
        .as_ref()
        .and_then(|health| health.topology.clone());
    let inner = state.query();
    #[cfg(feature = "storage-v2")]
    if let Some(v2) = &state.v2_queries {
        return store::serve(v2, |queries| {
            queries.diagnostics(&inner, topology, state.sampling.diagnostics())
        });
    }
    let result = (|| -> Result<Value, String> {
        let ch = inner
            .storage
            .clickhouse_storage()
            .ok_or_else(|| TRAFFIC_BACKEND_UNAVAILABLE.to_owned())?;
        let now = now_ms();
        let db_size = inner
            .storage
            .database_size_bytes()
            .map_err(|e| e.to_string())?;
        let active_flows = inner
            .storage
            .active_flow_count()
            .map_err(|e| e.to_string())?;
        let unknown_ratio = inner
            .storage
            .unknown_ratio(now.saturating_sub(DAY_MS))
            .map_err(|e| e.to_string())?;
        let retention = inner
            .storage
            .load_retention_policy()
            .map_err(|e| e.to_string())?;
        let gw_sql = "SELECT id, name, agent_version, kernel_version, openwrt_version, last_seen FROM gateways FINAL ORDER BY created_at LIMIT 1 FORMAT JSON";
        let res = ch.client().query_json(gw_sql).map_err(|e| e.to_string())?;
        let gateway = res["data"].as_array().and_then(|a| a.first()).map(|r| {
            json!({
                "id": r["id"].as_str().unwrap_or(""),
                "name": r["name"].as_str().unwrap_or(""),
                "agent_version": r["agent_version"].as_str().unwrap_or(""),
                "kernel_version": r["kernel_version"].as_str().unwrap_or(""),
                "openwrt_version": r["openwrt_version"].as_str().unwrap_or(""),
                "last_seen": r["last_seen"].as_i64().or_else(|| r["last_seen"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0),
            })
        });

        Ok(json!({
            "collector_version": env!("CARGO_PKG_VERSION"),
            "db_backend": inner.storage.backend_name(),
            "db_size_bytes": db_size,
            "sqlite": Value::Null,
            "gateway": gateway,
            "active_flows": active_flows,
            "unknown_ratio": unknown_ratio,
            "retention": {
                "flow_sessions_days": retention.flow_sessions_days,
                "dns_days": retention.dns_days,
                "minute_days": retention.minute_days,
                "hour_days": retention.hour_days,
                "day_days": retention.day_days,
            },
            "geo_enabled": inner.geo_provider.is_enabled(),
            "classification": inner.classifier.diagnostics(),
            "classifier_manager": classifier_manager_status(),
            "sampling": state.sampling.diagnostics(),
            "recognition": crate::recognition_diagnostics::diagnostics(&inner.storage, now.saturating_sub(DAY_MS))?,
            "topology": topology,
        }))
    })();
    result.map_or_else(storage_error, api_ok)
}

pub(crate) fn classifier_manager_status_from_path(path: &std::path::Path) -> Option<Value> {
    if !path.exists() {
        return None;
    }
    std::fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str::<Value>(&content).ok())
}

fn classifier_manager_status() -> Option<Value> {
    classifier_manager_status_from_path(std::path::Path::new(
        "/run/netqmon/classifier-manager-status.json",
    ))
}

fn api_ok(data: Value) -> Response {
    success(data, None, None)
}

fn success(
    data: impl Serialize,
    pagination: Option<Pagination>,
    precision: Option<Value>,
) -> Response {
    (
        StatusCode::OK,
        Json(SuccessEnvelope {
            schema_version: SCHEMA_VERSION,
            data,
            pagination,
            precision,
        }),
    )
        .into_response()
}

fn page_ok(items: Vec<Value>, page: Page, total: u64) -> Response {
    success(items, Some(pagination(page, total)), None)
}

fn pagination(page: Page, total: u64) -> Pagination {
    Pagination {
        limit: page.limit,
        offset: page.offset,
        total,
    }
}

fn icon_json(metadata: Option<crate::classifier::EntityMetadata>) -> Value {
    metadata.map_or(Value::Null, |metadata| json!(metadata.icon))
}

fn metadata_name(metadata: Option<&crate::classifier::EntityMetadata>, fallback: &str) -> String {
    metadata.map_or_else(|| fallback.to_owned(), |metadata| metadata.name.clone())
}

fn api_error(status: StatusCode, code: &str, message: &str) -> Response {
    api_error_response(status, &json!({ "code": code, "message": message }))
}

fn api_error_response(status: StatusCode, error: &Value) -> Response {
    (
        status,
        Json(json!({
            "schema_version": SCHEMA_VERSION,
            "error": error,
            "pagination": null,
        })),
    )
        .into_response()
}

fn storage_error<E: std::fmt::Display>(_error: E) -> Response {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage_error",
        "query could not be completed",
    )
}

#[cfg(feature = "storage-v2")]
fn scalar<P>(connection: &Connection, sql: &str, parameters: P) -> rusqlite::Result<i64>
where
    P: rusqlite::Params,
{
    connection.query_row(sql, parameters, |row| row.get(0))
}

pub(crate) fn format_mac(bytes: &[u8]) -> String {
    if bytes.len() != 6 {
        return "unknown".to_owned();
    }
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(feature = "storage-v2")]
fn device_identity_json(row: &Row<'_>, vendor_index: usize) -> rusqlite::Result<Value> {
    let device_type_override: Option<String> = row.get("device_type_override")?;
    let evidence_text: String = row
        .get::<_, Option<String>>(vendor_index + 5)?
        .unwrap_or_else(|| "[]".to_owned());
    let evidence = serde_json::from_str::<Value>(&evidence_text).unwrap_or_else(|_| json!([]));
    Ok(json!({
        "vendor": row.get::<_, Option<String>>(vendor_index)?,
        "device_type": row.get::<_, Option<String>>(vendor_index + 1)?,
        "os_family": row.get::<_, Option<String>>(vendor_index + 2)?,
        "model": row.get::<_, Option<String>>(vendor_index + 3)?,
        "confidence": row
            .get::<_, Option<String>>(vendor_index + 4)?
            .unwrap_or_else(|| "unknown".to_owned()),
        "vendor_confidence": row.get::<_, f64>(vendor_index + 6)?,
        "device_type_confidence": if device_type_override.is_some() { 1.0 } else { row.get::<_, f64>(vendor_index + 7)? },
        "device_type_override": device_type_override,
        "os_confidence": row.get::<_, f64>(vendor_index + 8)?,
        "model_confidence": row.get::<_, f64>(vendor_index + 9)?,
        "private_mac": row.get::<_, bool>(vendor_index + 10)?,
        "evidence": evidence,
    }))
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn valid_application_identifier(value: &str) -> bool {
    value
        .strip_prefix(PROTOCOL_APPLICATION_PREFIX)
        .is_some_and(valid_identifier)
        || valid_identifier(value)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn gateway_offline_after_ms() -> u64 {
    std::env::var("NETQMON_GATEWAY_OFFLINE_AFTER_MS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_GATEWAY_OFFLINE_AFTER_MS)
}

fn to_u64(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

async fn get_geo_settings(State(state): State<CollectorState>) -> Response {
    let (geo_directory, enabled) = {
        let inner = state.lock();
        (inner.geo_directory.clone(), inner.geo_provider.is_enabled())
    };
    let status = geo_updater::get_geo_status(&geo_directory, enabled);
    api_ok(json!(status))
}

#[derive(Clone, Debug, Default, Deserialize)]
struct GeoUpdateRequest {
    city_url: Option<String>,
    country_url: Option<String>,
    asn_url: Option<String>,
}

async fn post_geo_update(
    State(state): State<CollectorState>,
    body: Option<Json<GeoUpdateRequest>>,
) -> Response {
    let payload = body.map(|b| b.0).unwrap_or_default();
    // A client disconnect must allow publication and provider reload to finish together.
    match tokio::task::spawn_blocking(move || update_and_reload_geo(&state, payload)).await {
        Ok(response) => response,
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "geo_update_error",
            &error.to_string(),
        ),
    }
}

fn update_and_reload_geo(state: &CollectorState, payload: GeoUpdateRequest) -> Response {
    let guard = match GeoUpdateGuard::try_acquire() {
        Ok(guard) => guard,
        Err(error) => {
            return api_error(
                StatusCode::CONFLICT,
                "geo_update_in_progress",
                &error.to_string(),
            );
        }
    };
    let geo_directory = state.lock().geo_directory.clone();
    let city = payload
        .city_url
        .or(payload.country_url)
        .unwrap_or_else(|| geo_updater::DEFAULT_CITY_SOURCE.to_owned());
    let asn = payload
        .asn_url
        .unwrap_or_else(|| geo_updater::DEFAULT_ASN_SOURCE.to_owned());

    match geo_updater::update_geo_databases_with_urls(&geo_directory, &city, &asn, &guard) {
        Ok((directory, updated_files)) => {
            let enabled = reload_geo_provider(state, &directory);
            let status = geo_updater::get_geo_status(&directory, enabled);
            api_ok(json!({
                "success": true,
                "message": "Geo databases updated and reloaded successfully",
                "updated_files": updated_files,
                "status": status,
            }))
        }
        Err(
            ref error @ GeoUpdateError::Partial {
                ref directory,
                ref updated,
                ref failed,
                ..
            },
        ) => {
            reload_geo_provider(state, directory);
            api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "code": "geo_update_error",
                    "message": error.to_string(),
                    "updated": updated,
                    "failed": failed,
                }),
            )
        }
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "geo_update_error",
            &error.to_string(),
        ),
    }
}

fn reload_geo_provider(state: &CollectorState, directory: &FsPath) -> bool {
    let mut inner = state.lock();
    let load = netqmon_geo::LocalDbProvider::load(directory);
    for warning in &load.warnings {
        tracing::warn!(warning, "geo reload warning");
    }
    let enabled = load.provider.is_enabled();
    inner.geo_directory = directory.to_path_buf();
    inner.geo_provider = Arc::new(load.provider);
    *state
        .query_geo
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&inner.geo_provider);
    tracing::info!(enabled, directory = %directory.display(), "geo provider reloaded successfully");
    enabled
}

#[cfg(test)]
mod application_organization_tests {
    use super::normalized_application_organization_id;

    #[test]
    fn missing_and_unknown_organizations_normalize_to_null() {
        assert_eq!(normalized_application_organization_id(None, None), None);
        assert_eq!(
            normalized_application_organization_id(Some("unknown"), Some("unknown")),
            None
        );
        assert_eq!(normalized_application_organization_id(Some(""), None), None);
    }

    #[test]
    fn known_persisted_organization_precedes_classifier_fallback() {
        assert_eq!(
            normalized_application_organization_id(Some("org-live"), Some("org-fallback")),
            Some("org-live".to_owned())
        );
        assert_eq!(
            normalized_application_organization_id(Some("unknown"), Some("org-fallback")),
            Some("org-fallback".to_owned())
        );
    }
}

#[cfg(test)]
#[tokio::test]
async fn single_sided_window_returns_4xx() {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    let router = crate::internal_router(CollectorState::new("test"));
    for endpoint in ["destinations", "geo"] {
        for query in ["from=60000", "to=120000"] {
            let uri = format!("/internal/{endpoint}?{query}");
            let response = router
                .clone()
                .oneshot(Request::builder().uri(&uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["code"], "invalid_time_range", "{uri}");
        }
    }
}
