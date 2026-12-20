use super::*;
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, header},
    routing::get,
};
use netqmon_protocol::{quality as protocol, v1::QualitySettings};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::collections::HashMap;
use tower_http::timeout::TimeoutLayer;

type Filters = HashMap<String, String>;

pub(crate) fn router() -> Router<CollectorState> {
    Router::new()
        .route("/internal/quality/config", get(get_config).put(put_config))
        .route("/internal/quality/{resource}", get(read))
        .route("/internal/quality/{resource}/{id}", get(detail))
        .layer(DefaultBodyLimit::max(protocol::CONFIG_LIMIT))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(5),
        ))
}

fn scope(
    state: &CollectorState,
    headers: &HeaderMap,
    filters: &Filters,
) -> Result<String, Response> {
    let Some(token) = crate::bearer_token(headers) else {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    };
    if crate::auth::verify_token(state, token).is_err() {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    let id = gateway(state).unwrap_or_default();
    if filters.get("gateway_id").is_some_and(|s| *s != id) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    Ok(id)
}

fn ok(data: Value) -> Response {
    Json(json!({"schema_version":1,"data":data,"truncated":false})).into_response()
}

fn config_value(db: &Connection, id: &str) -> rusqlite::Result<Value> {
    let snap = config::snapshot(db, id)?;
    let (ack, seen) = config::ack(db, id)?.unwrap_or_default();
    let status = if seen == 0 {
        "pending"
    } else if unix_time_ms().saturating_sub(seen) > 120000 {
        "offline"
    } else if ack.config_epoch != snap.config_epoch
        || ack.revision != snap.revision
        || ack.hash != snap.hash
    {
        "pending"
    } else {
        &ack.status
    };
    Ok(
        json!({"revision":snap.revision,"config_epoch":snap.config_epoch,"desired":snap.desired,
        "effective":ack.effective,"ack_status":status,"reasons":ack.reasons}),
    )
}

async fn get_config(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
) -> Response {
    serve(state, headers, "config".into(), filters).await
}

async fn read(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path(resource): Path<String>,
    Query(filters): Query<Filters>,
) -> Response {
    if !protocol::valid_id(&resource) {
        return StatusCode::NOT_FOUND.into_response();
    }
    serve(state, headers, resource, filters).await
}

async fn detail(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path((resource, id)): Path<(String, String)>,
    Query(mut filters): Query<Filters>,
) -> Response {
    let key = match resource.as_str() {
        "events" if protocol::valid_id(&id) => "id",
        "clients" => "client_id",
        "applications" => "application_id",
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    filters.insert(key.to_string(), id);
    if resource == "events" {
        return serve(state, headers, "events/detail".into(), filters).await;
    }
    serve(state, headers, resource, filters).await
}

async fn serve(
    state: CollectorState,
    headers: HeaderMap,
    resource: String,
    filters: Filters,
) -> Response {
    let Ok(permit) = state.quality.queries.clone().try_acquire_owned() else {
        return unavailable();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        query(&state, &headers, &resource, filters)
    })
    .await
    .unwrap_or_else(|_| unavailable())
}

fn query(
    state: &CollectorState,
    headers: &HeaderMap,
    resource: &str,
    mut filters: Filters,
) -> Response {
    let id = match scope(state, headers, &filters) {
        Ok(id) => id,
        Err(r) => return r,
    };
    let access = state.license.quality_access();
    let pro = access.is_some();
    if !pro
        && (matches!(
            resource,
            "applications" | "events" | "events/detail" | "congestion"
        ) || filters.contains_key("application_id"))
    {
        return forbidden();
    }
    let event_detail = resource == "events/detail";
    let resource = match resource {
        "events/detail" => "events",
        "congestion" => "series",
        value => value,
    };
    if event_detail {
        filters.retain(|key, _| matches!(key.as_str(), "id" | "gateway_id"));
    }
    if resource == "events"
        && filters.get("cursor").is_some_and(|cursor| {
            !cursor.split_once(':').is_some_and(|(t, id)| {
                t.parse::<i64>().is_ok_and(|t| t >= 0) && protocol::valid_id(id)
            })
        })
    {
        return invalid();
    }
    if !matches!(
        resource,
        "overview"
            | "series"
            | "status"
            | "config"
            | "events"
            | "targets"
            | "applications"
            | "clients"
            | "interfaces"
    ) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if filters.keys().any(|k| {
        !matches!(
            k.as_str(),
            "gateway_id"
                | "from_ms"
                | "to_ms"
                | "method"
                | "target_id"
                | "config_revision"
                | "interface_id"
                | "cursor"
                | "direction"
                | "state"
                | "kind"
                | "id"
                | "path"
                | "family"
                | "application_id"
                | "client_id"
                | "group_by"
                | "measurements"
                | "limit"
                | "page"
                | "points"
        )
    }) || filters.values().any(|s| s.len() > 256)
        || filters.get("group_by").is_some_and(|value| {
            !matches!(
                (resource, value.as_str()),
                ("clients" | "applications", "id") | ("interfaces", "path")
            )
        })
        || filters.get("measurements").is_some_and(|value| {
            !matches!(resource, "overview" | "series")
                || !matches!(value.as_str(), "active" | "passive" | "wan")
        })
    {
        return invalid();
    }
    let number = |key: &str, default: u64| {
        filters
            .get(key)
            .map_or(Some(default), |v| v.parse::<u64>().ok())
    };
    let Some(to) = number("to_ms", unix_time_ms()) else {
        return invalid();
    };
    let Some(from) = number("from_ms", to.saturating_sub(86400000)) else {
        return invalid();
    };
    if from >= to
        || to - from > 90 * 86400000
        || to > unix_time_ms() + 300000
        || !matches!(number("limit", 100), Some(1..=100))
        || !matches!(number("page", 1), Some(1..=10000))
        || !matches!(number("points", 720), Some(1..=720))
    {
        return invalid();
    }
    let from = if event_detail {
        to.saturating_sub(90 * 86400000)
    } else {
        from
    };
    let respond = |mut value: Value| {
        if pro && state.license.quality_access() != access {
            return forbidden();
        }
        if gateway(state).unwrap_or_default() != id {
            return StatusCode::FORBIDDEN.into_response();
        }
        if event_detail {
            if value["items"][0].is_null() {
                return failure(StatusCode::NOT_FOUND, "quality_event_not_found");
            }
            return ok(value["items"][0].take());
        }
        ok(value)
    };
    filters.insert("from_ms".into(), from.to_string());
    filters.insert("to_ms".into(), to.to_string());
    let Ok(slot) = state.quality.store.lock() else {
        return unavailable();
    };
    let Some(store) = slot.as_ref() else {
        if resource == "status" {
            return ok(
                json!({"gateway_id":id,"pro":pro,"status":"unavailable","reason_codes":["storage_unavailable"],"last_seen_ms":null,"storage_bytes":0}),
            );
        }
        return unavailable();
    };
    let db = store.connection();
    if resource == "series" {
        let Ok(settings) = effective_config(db, &id) else {
            return unavailable();
        };
        for (name, bps) in [
            ("download_bps", settings.download_bps),
            ("upload_bps", settings.upload_bps),
        ] {
            if bps > 0 {
                filters.insert(name.to_string(), bps.to_string());
            }
        }
    }
    if !matches!(resource, "status" | "config") {
        match store.reader() {
            Ok(Some(reader)) => {
                drop(slot);
                let result = if resource == "events" {
                    congestion::events(reader.connection(), &id, &filters)
                } else {
                    reader.query(&id, resource, &filters, pro)
                };
                return match result {
                    Ok(data) => respond(data),
                    Err(error) => {
                        tracing::warn!(%error, "quality read failed");
                        unavailable()
                    }
                };
            }
            Err(_) => return unavailable(),
            Ok(None) => {}
        }
    }
    let value = match resource {
        "status" => {
            let Ok(bytes) = store.physical_bytes() else {
                return unavailable();
            };
            let (Ok(wal_bytes), Ok(oldest)) = (store.wal_bytes(), store.oldest_bucket_ms(&id, pro))
            else {
                return unavailable();
            };
            let retained_days =
                oldest.map(|at| unix_time_ms().saturating_sub(at) as f64 / 86400000.0);
            let (pending, lag) = if pro {
                let Ok(count) = db.query_row("SELECT count(*) FROM quality_attribution_pending WHERE gateway_id=? AND application_id='unattributed'", [&id], |r|r.get::<_,u64>(0)) else {return unavailable()};
                let now = unix_time_ms() / 1000;
                let Ok(bucket) = db.query_row("SELECT min(bucket) FROM current_congestion_input WHERE gateway=? AND pending=1 AND bucket>=? AND bucket<?", params![id,now.saturating_sub(300),now/10*10], |r|r.get::<_,Option<u64>>(0)) else {return unavailable()};
                (
                    Some(count),
                    bucket.map(|start| now.saturating_sub(start + 10) * 1000),
                )
            } else {
                (None, None)
            };
            let Ok(record) = config::ack(db, &id) else {
                return unavailable();
            };
            let seen = record.as_ref().map(|(_, ts)| *ts);
            let mut reasons = record
                .as_ref()
                .map(|(ack, _)| ack.reasons.clone())
                .unwrap_or_default();
            if pro
                && let Ok(Some(reason)) = congestion::status(db, &id)
                && reason != "ready"
            {
                reasons.push(reason);
            }
            let Ok(health) = db
                .query_row(
                    "SELECT h.health,h.seen FROM quality_agent_health h
                 LEFT JOIN quality_config_ack a ON a.gateway=h.gateway
                 WHERE h.gateway=?1 AND (a.stream IS NULL OR a.stream=h.stream)",
                    [&id],
                    |r| {
                        let bytes: Vec<u8> = r.get(0)?;
                        let health = netqmon_protocol::v1::QualityHealth::decode(bytes.as_slice())
                            .map_err(|_| rusqlite::Error::InvalidQuery)?;
                        Ok((health, r.get::<_, u64>(1)?))
                    },
                )
                .optional()
            else {
                return unavailable();
            };
            if let Some((health, _)) = &health {
                if health.dropped_windows > 0 {
                    reasons.push("queue_drop".into());
                }
                for reason in &health.reasons {
                    if protocol::valid_id(reason) && !reasons.contains(reason) {
                        reasons.push(reason.clone());
                    }
                }
            }
            let lost = state
                .quality
                .attribution
                .get()
                .map_or(0, |h| h.dropped.load(std::sync::atomic::Ordering::Relaxed));
            if lost > 0 {
                reasons.push("attribution_drop".to_string());
            }
            let status = if bytes >= 232 * 1024 * 1024 {
                reasons.push("storage_pressure".into());
                "degraded"
            } else if seen.is_none() {
                "no_data"
            } else if seen.is_some_and(|ts| unix_time_ms().saturating_sub(ts) > 120000) {
                "stale"
            } else if record
                .as_ref()
                .and_then(|(ack, _)| ack.effective.as_ref())
                .is_some_and(|s| !s.enabled)
            {
                "disabled"
            } else if !reasons.is_empty() {
                "partial"
            } else {
                "healthy"
            };
            Ok(
                json!({"gateway_id":id,"status":status,"pro":pro,"reason_codes":reasons,"last_seen_ms":seen,"storage_bytes":bytes,"attribution_drops":lost,
                    "physical_bytes":bytes,"wal_bytes":wal_bytes,"retained_days":retained_days,
                    "sampling_level":health.as_ref().and_then(|(h,_)|h.sampling_level),
                    "attribution_pending":pending,"rule_lag_ms":lag,
                    "dropped_windows":health.as_ref().map(|(h,_)|h.dropped_windows),
                    "last_report_ms":health.map(|(_,t)|t)}),
            )
        }
        "config" if id.is_empty() => Ok(
            json!({"revision":0,"desired":protocol::defaults(),"effective":null,"ack_status":"offline","reasons":["not_enrolled"]}),
        ),
        "config" => config_value(db, &id),
        "events" => congestion::events(db, &id, &filters),
        _ => store.query(&id, resource, &filters, pro),
    };
    match value {
        Ok(data) => respond(data),
        Err(e) => {
            tracing::warn!(%e,"quality query failed");
            unavailable()
        }
    }
}

async fn put_config(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Query(filters): Query<Filters>,
    body: Bytes,
) -> Response {
    let Some(rev) = headers
        .get(header::IF_MATCH)
        .or_else(|| headers.get("x-expected-quality-revision"))
        .and_then(|s| s.to_str().ok())
        .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
    else {
        return failure(
            StatusCode::PRECONDITION_REQUIRED,
            "expected_revision_required",
        );
    };
    let Ok(mut raw) = serde_json::from_slice::<Value>(&body) else {
        return invalid();
    };
    if let Some(obj) = raw.as_object_mut() {
        for field in ["upload_bps", "download_bps"] {
            if obj.get(field) == Some(&Value::Null) {
                obj.remove(field);
            }
        }
        if let Some(targets) = obj.get_mut("targets").and_then(Value::as_array_mut) {
            for target in targets {
                if let Some(obj) = target.as_object_mut() {
                    if obj.get("path") == Some(&Value::Null) {
                        obj.remove("path");
                    }
                }
            }
        }
    }
    let Ok(settings) = serde_json::from_value::<QualitySettings>(raw) else {
        return invalid();
    };
    if let Err(reason) = protocol::validate_settings(&settings) {
        return failure(StatusCode::UNPROCESSABLE_ENTITY, reason);
    }
    let Ok(permit) = state.quality.control.clone().try_acquire_owned() else {
        return unavailable();
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let id = match scope(&state, &headers, &filters) {
            Ok(id) => id,
            Err(response) => return response,
        };
        if id.is_empty() {
            return failure(StatusCode::CONFLICT, "not_enrolled");
        }
        let Ok(mut slot) = state.quality.store.lock() else { return unavailable() };
        let Some(store) = slot.as_mut() else { return unavailable() };
        if (settings.deep_enabled || settings.congestion_enabled || settings.retransmission_enabled)
            && state.license.quality_access().is_none() {
            return forbidden();
        }
        if !store.control_write_available().unwrap_or(false) {
            return pressure();
        }
        let Ok(tx) = store.connection_mut().transaction() else { return unavailable() };
        let Ok(current) = config::snapshot(&tx, &id) else { return unavailable() };
        if current.revision != rev {
            return failure(StatusCode::CONFLICT, "revision_conflict");
        }
        let hash = protocol::settings_hash(&settings);
        if hash != current.hash {
            let changed = tx.execute(
                "UPDATE quality_config_desired SET settings=?1,revision=revision+1 WHERE gateway=?2 AND revision=?3",
                params![settings.encode_to_vec(), id, rev],
            );
            if !matches!(changed, Ok(1)) || congestion::cutover(&tx, &id).is_err() { return unavailable() }
            if tx.execute("INSERT INTO quality_config_audit VALUES(?1,?2,?3,?4)",
                params![id, rev+1, unix_time_ms(), hash]).is_err()
                || tx.execute("DELETE FROM quality_config_audit WHERE gateway=?1 AND revision<=?2",
                    params![id,(rev+1).saturating_sub(128)]).is_err() {
                return unavailable();
            }
        }
        if tx.commit().is_err() { return unavailable() }
        if hash != current.hash && let Ok(mut grants) = state.quality.grants.lock() {
            grants.clear();
        }
        config_value(store.connection(), &id).map_or_else(|_| unavailable(), ok)
    }).await.unwrap_or_else(|_| unavailable())
}
