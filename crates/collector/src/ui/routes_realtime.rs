use axum::Extension;
use axum::body::Body;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Request, header};
use axum::response::Response;
use tower::ServiceExt;

use super::routes_api::{ApiRouterState, DemoModeFlag};

pub(super) async fn realtime(
    State(api_state): State<ApiRouterState>,
    Extension(DemoModeFlag(is_demo)): Extension<DemoModeFlag>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let internal = api_state.select_internal(is_demo, &headers);
    let params: Vec<_> =
        form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes()).collect();
    let mut uri = "/internal/realtime/stream".to_owned();
    let mut separator = '?';
    for key in ["status_only", "summary", "clients"] {
        if params
            .iter()
            .find(|(name, _)| name == key)
            .is_some_and(|(_, value)| value == "true")
        {
            uri.push(separator);
            uri.push_str(key);
            uri.push_str("=true");
            separator = '&';
        }
    }
    let request = Request::get(uri)
        .body(Body::empty())
        .expect("the realtime path and query are constructed from constants");
    let mut response = match internal.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    if response.status().is_success() {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, no-transform"),
        );
        response
            .headers_mut()
            .insert("x-accel-buffering", HeaderValue::from_static("no"));
    }
    response
}
