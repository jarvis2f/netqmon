use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use netqmon_storage::SessionRecord;
use serde_json::json;

use super::auth::{
    CLEAR_SESSION_COOKIE, SESSION_COOKIE, request_uses_https, same_origin, session_cookie,
};
use super::session::{self, SessionPayload};
use crate::auth::{self, Credentials, IssuedSession};
use crate::demo::{DemoComparisonSummary, resolve_demo_edition};
use crate::{CollectorState, unix_time_ms};

#[derive(Clone)]
struct AuthState {
    collector: CollectorState,
    secret: Arc<str>,
    demo_comparison: Option<DemoComparisonSummary>,
}

pub(super) fn router(
    collector: CollectorState,
    secret: Arc<str>,
    demo_comparison: Option<DemoComparisonSummary>,
) -> Router {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/setup", post(setup))
        .route("/api/auth/logout", post(logout))
        .route_layer(middleware::from_fn(check_origin))
        .route("/api/auth/status", get(status))
        .route("/api/auth/me", get(me))
        .with_state(AuthState {
            collector,
            secret,
            demo_comparison,
        })
}

async fn check_origin(request: Request, next: Next) -> Response {
    if !same_origin(request.headers(), request.uri()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "invalid origin"})),
        )
            .into_response();
    }
    next.run(request).await
}

async fn status(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    if state.collector.is_demo() {
        let edition = resolve_demo_edition(&headers);
        return Json(json!({
            "schema_version": 1,
            "data": {
                "setup_required": false,
                "demo_mode": true,
                "demo_edition": edition.as_str(),
            }
        }))
        .into_response();
    }
    auth::status_json(&state.collector)
}

async fn login(
    State(state): State<AuthState>,
    headers: HeaderMap,
    uri: Uri,
    Json(credentials): Json<Credentials>,
) -> Response {
    if state.collector.is_demo() {
        return crate::demo::read_only_rejection();
    }
    match auth::login_inner(&state.collector, credentials).await {
        Ok(session) => issued_response(session, &state.secret, request_uses_https(&headers, &uri)),
        Err(error) => error.into_response(),
    }
}

async fn setup(
    State(state): State<AuthState>,
    headers: HeaderMap,
    uri: Uri,
    Json(credentials): Json<Credentials>,
) -> Response {
    if state.collector.is_demo() {
        return crate::demo::read_only_rejection();
    }
    match auth::setup_inner(&state.collector, credentials).await {
        Ok(session) => issued_response(session, &state.secret, request_uses_https(&headers, &uri)),
        Err(error) => error.into_response(),
    }
}

fn issued_response(issued: IssuedSession, secret: &str, secure: bool) -> Response {
    let payload = SessionPayload {
        token: issued.session_token,
        user_id: issued.user_id,
        username: issued.username,
        expires_at_ms: issued.expires_at_ms,
    };
    let Ok(value) = session::seal(&payload, secret) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "session signing failed"})),
        )
            .into_response();
    };
    let expires =
        httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_millis(payload.expires_at_ms));
    (
        [(header::SET_COOKIE, session_cookie(&value, &expires, secure))],
        Json(json!({
            "schema_version": 1,
            "data": { "user": { "id": payload.user_id, "username": payload.username } }
        })),
    )
        .into_response()
}

fn open_cookie(headers: &HeaderMap, secret: &str) -> Option<SessionPayload> {
    let value = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == SESSION_COOKIE).then_some(value))?;
    session::open(value, secret, unix_time_ms())
}

pub(crate) fn verify_session(
    collector: &CollectorState,
    headers: &HeaderMap,
    secret: &str,
) -> Option<(SessionPayload, SessionRecord)> {
    let payload = open_cookie(headers, secret)?;
    let session = auth::verify_token(collector, &payload.token).ok()?;
    Some((payload, session))
}

async fn me(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    if state.collector.is_demo() {
        let edition = resolve_demo_edition(&headers);
        return (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "user": { "id": "demo", "username": "Demo" },
                "demo_mode": true,
                "demo_edition": edition.as_str(),
                "demo_comparison": state.demo_comparison,
            })),
        )
            .into_response();
    }
    let response = match verify_session(&state.collector, &headers, &state.secret) {
        Some((_, session)) => Json(json!({
            "user": { "id": session.user_id, "username": session.username }
        }))
        .into_response(),
        None => unauthorized(),
    };
    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
}

pub(super) fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "unauthorized"})),
    )
        .into_response()
}

async fn logout(State(state): State<AuthState>, headers: HeaderMap) -> Response {
    if state.collector.is_demo() {
        return crate::demo::read_only_rejection();
    }
    if let Some(payload) = open_cookie(&headers, &state.secret) {
        let _ = auth::logout_token(&state.collector, &payload.token);
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, CLEAR_SESSION_COOKIE)],
    )
        .into_response()
}
