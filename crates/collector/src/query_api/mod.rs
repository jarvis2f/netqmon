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
use rusqlite::params;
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
/// Coordinates are only served from a recent address observation; a WAN that
/// changed while echo discovery was blocked must not keep drawing arcs from an
/// old location.
const GATEWAY_PUBLIC_ADDRESS_TTL_MS: u64 = DAY_MS;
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

mod behaviors;
mod execution;
mod geo_accumulator;
mod geo_cache;
pub(crate) mod store;

mod flows;
mod settings;
use flows::*;
#[cfg(test)]
pub(crate) use settings::classifier_manager_status_from_path;
use settings::*;
pub(crate) fn router() -> Router<CollectorState> {
    let router = Router::new()
        .merge(crate::quality::router())
        .route("/internal/overview", get(overview))
        .route("/internal/overview/status", get(overview_status))
        .route("/internal/traffic", get(traffic))
        .route("/internal/clients", get(clients))
        .route(
            "/internal/clients/{id}/behaviors",
            get(behaviors::client_behaviors),
        )
        .route(
            "/internal/clients/{id}/behavior-history",
            get(behaviors::client_behavior_history),
        )
        .route(
            "/internal/clients/{id}/associations/v2",
            get(client_associations_v2),
        )
        .route("/internal/clients/{id}/flows/v2", get(client_flows_v2))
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
        .route(
            "/internal/insights/behaviors",
            get(behaviors::insights_behaviors),
        )
        .route(
            "/internal/insights/behavior-history",
            get(behaviors::insights_behavior_history),
        )
        .route("/internal/flows", get(flows))
        .route("/internal/flows/{id}", get(flow_detail))
        .route(
            "/internal/settings/retention",
            get(get_retention).put(put_retention),
        )
        .route("/internal/settings/retention/run", post(run_retention))
        .route(
            "/internal/settings/reporting",
            get(get_reporting).put(put_reporting),
        )
        .route("/internal/settings/reporting/run", post(post_reporting_run))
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
            truncated: false,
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
            truncated: false,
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
            truncated: false,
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
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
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

fn default_true() -> bool {
    true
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
    #[serde(default = "default_true")]
    include_points: bool,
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
    let to = query.to.unwrap_or_else(|| now_ms() / 60_000 * 60_000);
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
    let is_demo = state.is_demo();
    let now = now_ms();
    let gateway_status = if is_demo {
        "online"
    } else {
        gateway.as_ref().map_or("unenrolled", |gateway| {
            if now.saturating_sub(gateway["last_seen"].as_u64().unwrap_or(0)) <= offline_after_ms {
                "online"
            } else {
                "offline"
            }
        })
    };
    let gateway = gateway.map(|mut gateway| {
        if is_demo {
            gateway["last_seen"] = json!(now);
        }
        gateway["offline_after_ms"] = json!(offline_after_ms);
        gateway
    });
    let gateway_id = gateway
        .as_ref()
        .and_then(|gateway| gateway["id"].as_str())
        .map(str::to_owned);
    let record = gateway_id
        .as_deref()
        .and_then(|id| stored_gateway_public_address(&inner.storage, id));
    let (public_address, public_address_updated_at) = fresh_gateway_public_address(record);
    let (latitude, longitude) = public_address.as_deref().map_or((None, None), |address| {
        gateway_coordinates(inner.geo_provider.as_ref(), address)
    });
    let gateway = gateway.map(|mut gateway| {
        if let Some(object) = gateway.as_object_mut() {
            object.insert("public_address".to_owned(), json!(public_address));
            object.insert(
                "public_address_updated_at".to_owned(),
                json!(public_address_updated_at),
            );
            object.insert("latitude".to_owned(), json!(latitude));
            object.insert("longitude".to_owned(), json!(longitude));
        }
        gateway
    });
    let session_storage = state.session_storage_health.as_ref().map(|health| {
        health
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    let operational = state.operational_diagnostics_snapshot();
    let session_warning = session_storage.as_ref().and_then(|health| {
        if !health.detail_loss.known {
            return Some(
                "session detail completeness is unconfirmed; the durable marker is missing or unreadable"
                    .to_owned(),
            );
        }
        if health.detail_loss.rows > 0 {
            return Some(format!(
                "session detail loss: {} rows / {} bytes between {} and {}; completeness confirmed from {}",
                health.detail_loss.rows,
                health.detail_loss.bytes,
                health.detail_loss.first_ms.unwrap_or_default(),
                health.detail_loss.last_ms.unwrap_or_default(),
                health.detail_loss.since_ms.unwrap_or_default(),
            ));
        }
        if health.retained_unarchived > 0 {
            return Some(format!(
                "{} session rows are waiting for the cold archive",
                health.retained_unarchived
            ));
        }
        health.last_error.as_ref().map(|error| {
            format!("session archive maintenance failed {error}")
        })
    });
    let compaction_warning = operational.compaction.last_error.as_ref().and_then(|err| {
        if err.code == "pinned" && !operational.compaction.parts_pressure {
            return None;
        }
        Some(match err.env_var {
            Some(env_var) => format!(
                "{} archive compaction failed ({}, adjust {env_var}): {}",
                err.archive, err.code, err.message
            ),
            None => format!("{} archive compaction failed: {}", err.archive, err.message),
        })
    }).or_else(|| {
        (operational.compaction.scan_parts_limit > 0
            && operational.compaction.traffic_parts > operational.compaction.scan_parts_limit)
            .then(|| {
                format!(
                    "traffic archive has {} Parquet parts (query budget limit: {}); compaction is catching up",
                    operational.compaction.traffic_parts,
                    operational.compaction.scan_parts_limit
                )
            })
    });
    let storage_warning = match (session_warning, compaction_warning) {
        (Some(session), Some(compaction)) => Some(format!("{session}; {compaction}")),
        (Some(warning), None) | (None, Some(warning)) => Some(warning),
        (None, None) => None,
    };
    api_ok(json!({
        "gateway_status": gateway_status,
        "gateway": gateway,
        "controller_version": env!("CARGO_PKG_VERSION"),
        "topology": topology,
        "ingest": {
            "last_rejection": operational.last_ingest_rejection,
        },
        "storage": {
            "session_archive": session_storage,
            "compaction": operational.compaction,
            "warning": storage_warning,
        },
    }))
}

/// Reads the latest stored public address, keeping query failures non-fatal.
fn stored_gateway_public_address(
    storage: &netqmon_storage::Storage,
    gateway_id: &str,
) -> Option<netqmon_storage::GatewayPublicAddressRecord> {
    match storage.gateway_public_address(gateway_id) {
        Ok(record) => record,
        Err(error) => {
            tracing::warn!(%error, "Gateway public address history could not be read");
            None
        }
    }
}

/// Returns the address when the observation is recent enough to describe the
/// current WAN, plus the observation time for operators and clients.
fn fresh_gateway_public_address(
    record: Option<netqmon_storage::GatewayPublicAddressRecord>,
) -> (Option<String>, Option<u64>) {
    let updated_at = record.as_ref().map(|record| record.updated_at);
    let now = now_ms();
    let address = record.and_then(|record| {
        (now.saturating_sub(record.updated_at) <= GATEWAY_PUBLIC_ADDRESS_TTL_MS)
            .then_some(record.address)
    });
    (address, updated_at)
}

/// Geolocates the gateway WAN address reported by the agent.
fn gateway_coordinates(
    geo_provider: &dyn GeoProvider,
    public_address: &str,
) -> (Option<f64>, Option<f64>) {
    let Some(ip) = public_address.parse::<IpAddr>().ok() else {
        return (None, None);
    };
    match geo_provider.lookup(ip) {
        Ok(Some(record)) => (
            record
                .latitude
                .filter(|value| value.is_finite() && (-90.0..=90.0).contains(value)),
            record
                .longitude
                .filter(|value| value.is_finite() && (-180.0..=180.0).contains(value)),
        ),
        Ok(None) => (None, None),
        Err(error) => {
            tracing::warn!(%ip, %error, "Gateway geo lookup failed");
            (None, None)
        }
    }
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
    let is_demo = state.is_demo();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.overview(&inner, &snapshot, query.summary, is_demo)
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
                    let record = gateway
                        .get("id")
                        .and_then(|id| id.as_str())
                        .and_then(|id| stored_gateway_public_address(&inner.storage, id));
                    let (public_address, public_address_updated_at) =
                        fresh_gateway_public_address(record);
                    let (latitude, longitude) =
                        public_address.as_deref().map_or((None, None), |address| {
                            gateway_coordinates(inner.geo_provider.as_ref(), address)
                        });
                    gateway.insert("public_address".to_owned(), json!(public_address));
                    gateway.insert(
                        "public_address_updated_at".to_owned(),
                        json!(public_address_updated_at),
                    );
                    gateway.insert("latitude".to_owned(), json!(latitude));
                    gateway.insert("longitude".to_owned(), json!(longitude));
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
        query.include_points,
    )
}

#[allow(clippy::too_many_arguments)]
fn traffic_breakdown(
    state: &CollectorState,
    from: u64,
    to: u64,
    group_by: &str,
    page: Page,
    scope: Option<i64>,
    direction: Option<i64>,
    include_points: bool,
) -> Response {
    let inner = state.query();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.traffic(
                &inner,
                (from, to),
                group_by,
                page,
                scope,
                direction,
                include_points,
            )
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
                include_points,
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

fn query_scope_name(value: Option<i64>) -> &'static str {
    match value {
        Some(value) if value == netqmon_protocol::v1::FlowScope::Internet as i64 => "internet",
        Some(value) if value == netqmon_protocol::v1::FlowScope::Internal as i64 => "internal",
        Some(value) if value == netqmon_protocol::v1::FlowScope::Tunnel as i64 => "tunnel",
        _ => "all",
    }
}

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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.clients(&inner, page, window)
        });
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| queries.client_detail(&inner, id));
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
            if let Some(traffic_queries) = &state.traffic_queries {
                let inner = state.query();
                return store::serve(traffic_queries, |queries| {
                    queries.client_detail_after_update(&inner, id)
                });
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
    // Resolve the client identity via the bounded in-memory cache (falling back
    // to SQLite only on miss) before any traffic scan starts.
    let identity = match state.resolve_device_identity(id) {
        Ok(identity) => identity,
        Err(error) => return store::respond(Err(error)),
    };
    let classifier = state.query_classifier.clone();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.client_related(
                &classifier,
                identity.as_ref(),
                &relation,
                page,
                (from, to),
                scope,
            )
        });
    }
    let inner = state.query();
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        if !matches!(
            relation.as_str(),
            "traffic" | "applications" | "domains" | "destinations" | "flows" | "associations"
        ) {
            return api_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "client relation was not found",
            );
        }
        if relation == "associations" {
            let mut combined = serde_json::Map::new();
            for relation in ["applications", "domains", "destinations"] {
                let value = match clickhouse.query_client_related(
                    id,
                    relation,
                    from,
                    to,
                    scope,
                    page.limit,
                    page.offset,
                ) {
                    Ok(value) => {
                        enrich_clickhouse_client_relation(relation, value, &inner.classifier)
                    }
                    Err(error) => return storage_error(error),
                };
                combined.insert(relation.to_owned(), value);
            }
            return api_ok(Value::Object(combined));
        }
        return clickhouse
            .query_client_related(id, &relation, from, to, scope, page.limit, page.offset)
            .map(|value| enrich_clickhouse_client_relation(&relation, value, &inner.classifier))
            .map_or_else(storage_error, api_ok);
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

#[allow(clippy::too_many_lines)]
async fn client_associations_v2(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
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
    let identity = match state.resolve_device_identity(id) {
        Ok(identity) => identity,
        Err(error) => return store::respond(Err(error)),
    };
    let classifier = state.query_classifier.clone();
    let geo_provider = state.query_geo_provider();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            store::respond(
                queries
                    .client_associations_v2(
                        &classifier,
                        geo_provider.as_ref(),
                        identity.as_ref(),
                        page,
                        (from, to),
                        scope,
                    )
                    .map(api_ok),
            )
        });
    }
    let inner = state.query();
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        let mut combined = serde_json::Map::new();
        for relation in ["applications", "domains", "destinations"] {
            let value = match clickhouse.query_client_related(
                id,
                relation,
                from,
                to,
                scope,
                page.limit,
                page.offset,
            ) {
                Ok(value) => enrich_clickhouse_client_relation(relation, value, &inner.classifier),
                Err(error) => return storage_error(error),
            };
            combined.insert(relation.to_owned(), value);
        }
        return api_ok(clickhouse_associations_v2_payload(&combined, from, to));
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

async fn client_flows_v2(
    State(state): State<CollectorState>,
    Path(id): Path<String>,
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
    let identity = match state.resolve_device_identity(id) {
        Ok(identity) => identity,
        Err(error) => return store::respond(Err(error)),
    };
    let classifier = state.query_classifier.clone();
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            store::respond(
                queries
                    .client_flows_v2(&classifier, identity.as_ref(), page, (from, to), scope)
                    .map(api_ok),
            )
        });
    }
    let inner = state.query();
    if let Some(clickhouse) = inner.storage.clickhouse_storage() {
        return match clickhouse.query_client_related(
            id,
            "flows",
            from,
            to,
            scope,
            page.limit,
            page.offset,
        ) {
            Ok(value) => api_ok(clickhouse_flows_v2_payload(value, from, to)),
            Err(error) => storage_error(error),
        };
    }
    storage_error(TRAFFIC_BACKEND_UNAVAILABLE)
}

fn clickhouse_flows_v2_payload(value: Value, from: u64, to: u64) -> Value {
    json!({
        "items": value.as_array().cloned().unwrap_or_default(),
        "coverage": {
            "basis": "session_lifetime",
            "requested": {"from": from, "to": to},
            "effective": {"from": from, "to": to},
            "retained_from": 0,
            "retention_clipped": false,
            "confirmed_from": null,
            "history_unconfirmed": true,
            "complete": false,
            "scan_partial": false,
            "page_truncated": false,
            "rows_decoded": 0,
            "rows_matched": 0,
            "parts_skipped": 0,
            "detail_loss": {
                "known": false,
                "rows": 0,
                "bytes": 0,
                "first_ms": null,
                "last_ms": null,
                "since_ms": null,
                "overlaps_window": false,
            },
        },
    })
}

fn enrich_clickhouse_client_relation(
    relation: &str,
    mut value: Value,
    classifier: &crate::classifier::ClassifierHandle,
) -> Value {
    if let Some(items) = value.as_array_mut() {
        if matches!(relation, "applications" | "flows") {
            for item in items {
                let app = item["application_id"]
                    .as_str()
                    .or_else(|| item["application"].as_str())
                    .unwrap_or("unknown");
                let metadata = classifier.application_metadata(app);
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
}

fn clickhouse_association_bucket(items: &[Value]) -> Value {
    let mut upload = 0_u64;
    let mut download = 0_u64;
    let mut packets = 0_u64;
    let mut flows = 0_u64;
    let mut first_seen: Option<u64> = None;
    let mut last_seen: Option<u64> = None;
    for item in items {
        let number = |key: &str| item[key].as_u64().unwrap_or(0);
        upload = upload.saturating_add(number("upload_bytes"));
        download = download.saturating_add(number("download_bytes"));
        packets = packets.saturating_add(number("packets"));
        flows = flows.saturating_add(number("flow_count"));
        if let Some(value) = item["first_seen"].as_u64() {
            first_seen = Some(first_seen.map_or(value, |current| current.min(value)));
        }
        if let Some(value) = item["last_seen"].as_u64() {
            last_seen = Some(last_seen.map_or(value, |current| current.max(value)));
        }
    }
    json!({
        "upload_bytes": upload,
        "download_bytes": download,
        "packets": packets,
        "flow_count": flows,
        "first_seen": first_seen,
        "last_seen": last_seen,
    })
}

fn clickhouse_association_group(
    value: &Value,
    partial: bool,
    basis: &str,
    coverage_ref: &str,
) -> Value {
    let items = value.as_array().cloned().unwrap_or_default();
    let total = clickhouse_association_bucket(&items);
    let empty = clickhouse_association_bucket(&[]);
    json!({
        "items": items,
        "unattributed": {"unknown": empty, "other": empty},
        "partial": partial,
        "truncated": false,
        "total": total,
        "total_items": items.len(),
        "basis": basis,
        "coverage_ref": coverage_ref,
    })
}

/// Wrap the ClickHouse relation arrays in the versioned aggregate shape.
/// ClickHouse has no durable session detail marker, so the session side stays
/// explicitly unconfirmed instead of being reported as complete.
fn clickhouse_associations_v2_payload(
    combined: &serde_json::Map<String, Value>,
    from: u64,
    to: u64,
) -> Value {
    let group = |key: &str| {
        combined.get(key).map_or_else(
            || {
                clickhouse_association_group(
                    &Value::Array(Vec::new()),
                    false,
                    "rollup_window",
                    "coverage.rollup",
                )
            },
            |value| clickhouse_association_group(value, false, "rollup_window", "coverage.rollup"),
        )
    };
    let applications = group("applications");
    let domains = group("domains");
    let destinations = group("destinations");
    let totals = combined
        .get("applications")
        .and_then(Value::as_array)
        .map_or_else(
            || clickhouse_association_bucket(&[]),
            |items| clickhouse_association_bucket(items),
        );
    let session_coverage = json!({
        "basis": "session_lifetime",
        "requested": {"from": from, "to": to},
        "effective": {"from": from, "to": to},
        "retained_from": 0,
        "retention_clipped": false,
        "confirmed_from": null,
        "history_unconfirmed": true,
        "complete": false,
        "scan_partial": false,
        "page_truncated": false,
        "rows_decoded": 0,
        "rows_matched": 0,
        "parts_skipped": 0,
        "detail_loss": {
            "known": false,
            "rows": 0,
            "bytes": 0,
            "first_ms": null,
            "last_ms": null,
            "since_ms": null,
            "overlaps_window": false,
        },
    });
    json!({
        "contract": "client-associations-v2",
        "coverage": {
            "rollup": {
                "basis": "rollup_window",
                "requested": {"from": from, "to": to},
                "effective": {"from": from, "to": to},
                "complete": false,
                "precision": null,
            },
            "session": session_coverage,
        },
        "applications": applications,
        "domains": domains,
        "destinations": destinations,
        "ports": clickhouse_association_group(
            &Value::Array(Vec::new()),
            true,
            "session_lifetime",
            "coverage.session",
        ),
        "session": {
            "applications": group("applications"),
            "domains": group("domains"),
            "destinations": group("destinations"),
        },
        "totals": {
            "rollup": totals,
            "session": clickhouse_association_bucket(&[]),
        },
    })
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.flow_groups(&inner, page, true)
        });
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
            queries.flow_groups(&inner, page, false)
        });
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| queries.domains(page));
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return match query_window(query.from, query.to) {
            Ok(window) => store::serve(traffic_queries, |queries| {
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
    geo: netqmon_geo::GeoRecord,
    inner: &crate::QueryContext<'_>,
) -> Value {
    let remote_ip = format_ip(address);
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return match query_window(query.from, query.to) {
            Ok(window) => store::serve(traffic_queries, |queries| {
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
    if let Some(traffic_queries) = &state.traffic_queries {
        return store::serve(traffic_queries, |queries| {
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

fn accumulate_geo_record(
    accumulator: &mut geo_accumulator::GeoAccumulator,
    record: Option<netqmon_geo::GeoRecord>,
    bytes: u64,
) -> rusqlite::Result<()> {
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

fn accumulate_geo_value(
    inner: &crate::QueryContext<'_>,
    accumulator: &mut geo_accumulator::GeoAccumulator,
    address: Vec<u8>,
    bytes: u64,
    lang: Option<&str>,
) -> rusqlite::Result<()> {
    let record = crate::decode_ip(&address).and_then(|ip| {
        match inner.geo_provider.lookup_with_lang(ip, lang) {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(%ip, %error, "Geo lookup failed");
                None
            }
        }
    });
    accumulate_geo_record(accumulator, record, bytes)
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

fn query_clients_page(
    connection: &Connection,
    page_rows: &[(i64, i64, i64, i64)],
    traffic_last_seen: &HashMap<i64, i64>,
) -> rusqlite::Result<Vec<Value>> {
    if page_rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_id: HashMap<i64, Value> = HashMap::with_capacity(page_rows.len());
    let traffic_by_id: HashMap<i64, (i64, i64, i64)> = page_rows
        .iter()
        .map(|&(id, up, down, flows)| (id, (up, down, flows)))
        .collect();
    for chunk in page_rows.chunks(500) {
        let mut placeholders = String::with_capacity(chunk.len() * 2);
        for idx in 0..chunk.len() {
            if idx > 0 {
                placeholders.push(',');
            }
            placeholders.push('?');
        }
        let sql = format!(
            "SELECT d.id, d.mac, COALESCE(d.display_name, d.hostname, ''), d.vendor,
                    COALESCE(d.device_type_override, d.device_type), d.os_family, d.model, d.identity_confidence,
                    COALESCE((SELECT json_group_array(json_object(
                        'source', e.source, 'field', e.field, 'value', e.value,
                        'confidence', e.confidence, 'first_seen', e.first_seen,
                        'last_seen', e.last_seen, 'hit_count', e.hit_count,
                        'metadata_json', e.metadata_json))
                      FROM device_evidence e WHERE e.gateway_id = d.gateway_id AND e.mac = d.mac), '[]'),
                    d.vendor_confidence, d.device_type_confidence, d.os_confidence,
                    d.model_confidence, d.private_mac, d.last_seen,
                    (SELECT ip FROM device_addresses a WHERE a.device_id = d.id
                     ORDER BY a.last_seen DESC, a.ip_version LIMIT 1),
                    CASE WHEN EXISTS(SELECT 1 FROM device_addresses a WHERE a.device_id = d.id)
                          AND NOT EXISTS(SELECT 1 FROM device_addresses a WHERE a.device_id = d.id LIMIT 1 OFFSET 1)
                         THEN 1 ELSE 0 END,
                    (SELECT application_id FROM device_addresses a WHERE a.device_id = d.id LIMIT 1),
                    (SELECT application_confidence FROM device_addresses a WHERE a.device_id = d.id LIMIT 1),
                    (SELECT application_source FROM device_addresses a WHERE a.device_id = d.id LIMIT 1),
                    d.device_type_override, d.hostname
             FROM devices d
             WHERE d.id IN ({placeholders})"
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows =
            statement.query(rusqlite::params_from_iter(chunk.iter().map(|&(id, ..)| id)))?;
        while let Some(row) = rows.next()? {
            let device_id: i64 = row.get(0)?;
            let mac: Vec<u8> = row.get(1)?;
            let ip = row
                .get::<_, Option<Vec<u8>>>(15)?
                .map(|value| format_ip(&value));
            let single_addr: i64 = row.get(16)?;
            let self_host_application = if single_addr == 1 {
                row.get::<_, Option<String>>(17)?.map(|application_id| {
                    json!({
                        "application_id": application_id,
                        "confidence": row.get::<_, f64>(18).unwrap_or(0.0),
                        "source": row.get::<_, Option<String>>(19).ok().flatten(),
                        "role": "server",
                    })
                })
            } else {
                None
            };
            let (upload_bytes, download_bytes, flow_count) =
                traffic_by_id.get(&device_id).copied().unwrap_or((0, 0, 0));
            let last_traffic_seen = traffic_last_seen.get(&device_id).copied();
            by_id.insert(
                device_id,
                json!({
                    "id": device_id,
                    "mac": format_mac(&mac),
                    "name": row.get::<_, String>(2)?,
                    "vendor": row.get::<_, Option<String>>(3)?,
                    "identity": device_identity_json(row, 3)?,
                    "last_seen": row.get::<_, i64>(14)?,
                    "last_traffic_seen": last_traffic_seen,
                    "upload_bytes": upload_bytes,
                    "download_bytes": download_bytes,
                    "flow_count": flow_count,
                    "ip": ip,
                    "self_host_application": self_host_application,
                    "hostname": row.get::<_, Option<String>>(21)?,
                }),
            );
        }
    }
    let mut items = Vec::with_capacity(page_rows.len());
    for &(device_id, ..) in page_rows {
        if let Some(item) = by_id.remove(&device_id) {
            items.push(item);
        }
    }
    Ok(items)
}

fn api_ok(data: Value) -> Response {
    success(data, None, None)
}

/// Successful response whose payload was cut short by the scan budget.
fn partial_ok(data: Value) -> Response {
    partial(data, None, None)
}

fn success(
    data: impl Serialize,
    pagination: Option<Pagination>,
    precision: Option<Value>,
) -> Response {
    success_truncated(data, pagination, precision, false)
}

fn partial(
    data: impl Serialize,
    pagination: Option<Pagination>,
    precision: Option<Value>,
) -> Response {
    success_truncated(data, pagination, precision, true)
}

fn success_truncated(
    data: impl Serialize,
    pagination: Option<Pagination>,
    precision: Option<Value>,
    truncated: bool,
) -> Response {
    (
        StatusCode::OK,
        Json(SuccessEnvelope {
            schema_version: SCHEMA_VERSION,
            data,
            pagination,
            precision,
            truncated,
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
