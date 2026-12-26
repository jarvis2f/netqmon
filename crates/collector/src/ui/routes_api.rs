use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Extension, Json, Router};
use percent_encoding::percent_decode_str;
use serde_json::json;
use tower::ServiceExt;

use super::auth::same_origin;
use super::routes_auth::{unauthorized, verify_session};
use super::routes_releases::{self, ReleaseCache};
use super::session::SessionPayload;
use crate::CollectorState;
use crate::demo::{DemoEdition, resolve_demo_edition};

#[derive(Clone)]
pub(super) struct ApiRouterState {
    pub(super) internal: Router,
    pub(super) community_internal: Option<Router>,
}

impl ApiRouterState {
    pub(super) fn select_internal(&self, is_demo: bool, headers: &axum::http::HeaderMap) -> Router {
        if is_demo
            && resolve_demo_edition(headers) == DemoEdition::Community
            && let Some(community) = &self.community_internal
        {
            return community.clone();
        }
        self.internal.clone()
    }
}

const RESOURCES: [&str; 16] = [
    "overview",
    "traffic",
    "clients",
    "applications",
    "organizations",
    "protocols",
    "domains",
    "destinations",
    "geo",
    "insights",
    "flows",
    "settings",
    "icons",
    "rules",
    "policies",
    "quality",
];

pub(super) fn router(
    collector: CollectorState,
    secret: Arc<str>,
    internal: Router,
    community_internal: Option<Router>,
) -> Router {
    router_with_releases(collector, secret, internal, community_internal, None)
}

pub(crate) fn router_with_releases(
    collector: CollectorState,
    secret: Arc<str>,
    internal: Router,
    community_internal: Option<Router>,
    releases: Option<Arc<ReleaseCache>>,
) -> Router {
    Router::new()
        .route("/api/{*path}", any(dispatch))
        .route("/api/realtime", get(super::routes_realtime::realtime))
        .with_state(ApiRouterState {
            internal,
            community_internal,
        })
        .merge(releases.map_or_else(routes_releases::router, routes_releases::router_with))
        .route_layer(middleware::from_fn_with_state(
            (collector, secret),
            require_session,
        ))
}

#[derive(Clone, Copy)]
pub(super) struct DemoModeFlag(pub(super) bool);

async fn require_session(
    State((collector, secret)): State<(CollectorState, Arc<str>)>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path == "/api/auth" || path.starts_with("/api/auth/") {
        return unknown_resource();
    }
    if collector.is_demo() {
        if path == "/api/settings" || path.starts_with("/api/settings/") {
            return unknown_resource();
        }
        request.extensions_mut().insert(DemoModeFlag(true));
        request.extensions_mut().insert(SessionPayload {
            token: "demo".to_owned(),
            user_id: "demo".to_owned(),
            username: "Demo".to_owned(),
            expires_at_ms: u64::MAX,
        });
        return next.run(request).await;
    }
    let Some((payload, _)) = verify_session(&collector, request.headers(), &secret) else {
        return unauthorized();
    };
    request.extensions_mut().insert(DemoModeFlag(false));
    request.extensions_mut().insert(payload);
    next.run(request).await
}

fn validated_path(path: &str) -> Option<(String, bool)> {
    let mut segments = path.strip_prefix("/api/")?.split('/');
    let resource = percent_decode_str(segments.next()?).decode_utf8().ok()?;
    if !RESOURCES.contains(&resource.as_ref()) {
        return None;
    }
    let mut internal_path = format!("/internal/{resource}");
    for (index, segment) in segments.enumerate() {
        let segment = percent_decode_str(segment).decode_utf8().ok()?;
        if segment == "." || segment == ".." {
            return None;
        }
        let id = if (resource == "applications" && index == 0)
            || (index == 1 && internal_path == "/internal/quality/applications")
        {
            segment.strip_prefix("protocol:").unwrap_or(&segment)
        } else {
            &segment
        };
        if id.is_empty()
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return None;
        }
        internal_path.push('/');
        internal_path.push_str(&segment);
    }
    Some((internal_path, resource == "policies"))
}

pub(super) fn unknown_resource() -> Response {
    api_error(StatusCode::NOT_FOUND, "unknown API resource")
}

fn api_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

async fn dispatch(
    State(api_state): State<ApiRouterState>,
    Extension(session): Extension<SessionPayload>,
    Extension(DemoModeFlag(is_demo)): Extension<DemoModeFlag>,
    request: Request,
) -> Response {
    let internal = api_state.select_internal(is_demo, request.headers());
    let Some((mut path, policy)) = validated_path(request.uri().path()) else {
        return unknown_resource();
    };
    if is_demo {
        if path == "/internal/settings" || path.starts_with("/internal/settings/") {
            return unknown_resource();
        }
        let is_mutating = matches!(
            *request.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        if is_mutating {
            let is_preview =
                *request.method() == Method::POST && path == "/internal/policies/preview";
            if !is_preview {
                return crate::demo::read_only_rejection();
            }
            if !same_origin(request.headers(), request.uri()) {
                return api_error(StatusCode::FORBIDDEN, "invalid origin");
            }
        }
    }
    let method = match *request.method() {
        Method::GET | Method::HEAD => Method::GET,
        Method::POST => Method::POST,
        Method::PUT => Method::PUT,
        Method::PATCH | Method::DELETE if policy => request.method().clone(),
        Method::OPTIONS => {
            return (
                StatusCode::NO_CONTENT,
                [(
                    header::ALLOW,
                    "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT",
                )],
            )
                .into_response();
        }
        _ => return api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
    };
    let protected = policy || path.starts_with("/internal/quality/");
    if protected && method != Method::GET && !same_origin(request.headers(), request.uri()) {
        return api_error(StatusCode::FORBIDDEN, "invalid origin");
    }
    if let Some(query) = request.uri().query() {
        path.push('?');
        path.push_str(query);
    }
    let Ok(uri) = path.parse::<Uri>() else {
        return unknown_resource();
    };

    let (incoming, body) = request.into_parts();
    let mut forwarded = Request::new(if matches!(method, Method::GET | Method::DELETE) {
        Body::empty()
    } else {
        body
    });
    *forwarded.uri_mut() = uri;
    *forwarded.method_mut() = method.clone();
    let headers = forwarded.headers_mut();
    if protected {
        let Ok(mut bearer) = HeaderValue::from_str(&format!("Bearer {}", session.token)) else {
            return unauthorized();
        };
        bearer.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, bearer);
    }
    if method == Method::GET {
        if let Some(value) = incoming.headers.get(header::ACCEPT_LANGUAGE) {
            headers.insert(header::ACCEPT_LANGUAGE, value.clone());
        }
    } else {
        if policy {
            for name in [
                header::IF_MATCH,
                header::HeaderName::from_static("x-expected-policy-version"),
            ] {
                if let Some(value) = incoming.headers.get(&name) {
                    headers.insert(name, value.clone());
                }
            }
        }
        if method != Method::DELETE {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
    }

    match internal.oneshot(forwarded).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_path_rejects_dot_segments_and_keeps_protocol_prefix() {
        assert_eq!(
            validated_path("/api/applications/protocol%3Atls"),
            Some(("/internal/applications/protocol:tls".to_owned(), false))
        );
        assert_eq!(
            validated_path("/api/policies/p-1.2_3"),
            Some(("/internal/policies/p-1.2_3".to_owned(), true))
        );
        for invalid in [
            "/api/clients/.",
            "/api/clients/..",
            "/api/overview/%2e%2e/health",
            "/api/applications/..",
            "/api/applications/.",
        ] {
            assert_eq!(validated_path(invalid), None, "{invalid}");
        }
    }
}
