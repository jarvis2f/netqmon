use std::path::Path;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use percent_encoding::percent_decode_str;
use tower_http::services::{ServeDir, ServeFile};

#[cfg(test)]
pub(crate) use super::routes_releases::Release;
pub(crate) use super::routes_releases::ReleaseCache;
use crate::CollectorState;
use crate::demo::DemoComparisonSummary;

pub(crate) fn router(
    dist_dir: impl AsRef<Path>,
    collector: CollectorState,
    secret: Arc<str>,
    internal: Router,
) -> Router {
    let releases = if collector.is_demo() {
        Some(Arc::new(ReleaseCache::new(
            || Box::pin(async { Ok(Vec::new()) }),
            std::time::Instant::now,
        )))
    } else {
        None
    };
    router_inner(dist_dir, collector, secret, internal, None, None, releases)
}

pub(crate) fn router_for_demo(
    dist_dir: impl AsRef<Path>,
    pro_collector: CollectorState,
    secret: Arc<str>,
    pro_internal: Router,
    community_internal: Router,
    comparison: DemoComparisonSummary,
) -> Router {
    let releases = Some(Arc::new(ReleaseCache::new(
        || Box::pin(async { Ok(Vec::new()) }),
        std::time::Instant::now,
    )));
    router_inner(
        dist_dir,
        pro_collector,
        secret,
        pro_internal,
        Some(community_internal),
        Some(comparison),
        releases,
    )
}

#[cfg(test)]
pub(crate) fn router_with_releases(
    dist_dir: impl AsRef<Path>,
    collector: CollectorState,
    secret: Arc<str>,
    internal: Router,
    releases: Option<Arc<ReleaseCache>>,
) -> Router {
    router_inner(dist_dir, collector, secret, internal, None, None, releases)
}

fn router_inner(
    dist_dir: impl AsRef<Path>,
    collector: CollectorState,
    secret: Arc<str>,
    internal: Router,
    community_internal: Option<Router>,
    demo_comparison: Option<DemoComparisonSummary>,
    releases: Option<Arc<ReleaseCache>>,
) -> Router {
    let dir = dist_dir.as_ref().to_path_buf();
    Router::new()
        .nest_service(
            "/assets",
            ServeDir::new(dir.join("assets")).append_index_html_on_directories(false),
        )
        .fallback_service(ServeDir::new(&dir).fallback(ServeFile::new(dir.join("index.html"))))
        .layer(middleware::from_fn(static_headers))
        .merge(super::routes_auth::router(
            collector.clone(),
            secret.clone(),
            demo_comparison,
        ))
        .merge(match releases {
            Some(cache) => super::routes_api::router_with_releases(
                collector,
                secret,
                internal,
                community_internal,
                Some(cache),
            ),
            None => super::routes_api::router(collector, secret, internal, community_internal),
        })
}

async fn static_headers(request: Request<Body>, next: Next) -> Response {
    let path = request.uri().path();
    if path.starts_with("/api/") || path == "/api" {
        return super::routes_api::unknown_resource();
    }
    if path.starts_with("/internal/") || path == "/internal" {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"not_found"}"#,
        )
            .into_response();
    }
    let Ok(is_asset) = classify_asset_path(path) else {
        return (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            r#"{"error":"not_found"}"#,
        )
            .into_response();
    };
    let mut response = next.run(request).await;
    let cache_control = if is_asset {
        if response.status().is_success() {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }
    } else {
        "no-cache"
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, cache_control.parse().unwrap());
    response
}

fn classify_asset_path(path: &str) -> Result<bool, ()> {
    // The decoder leaves malformed escapes intact, so validate them first.
    if path.split('%').skip(1).any(|suffix| {
        !matches!(suffix.as_bytes(), [hi, lo, ..] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit())
    }) {
        return Err(());
    }
    let decoded = percent_decode_str(path).decode_utf8().map_err(|_| ())?;
    let mut normalized = decoded.trim_start_matches('/');
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.trim_start_matches('/');
    }
    if normalized == "assets" || normalized.starts_with("assets/") {
        return (path.strip_prefix('/') == Some(normalized))
            .then_some(true)
            .ok_or(());
    }
    Ok(false)
}
