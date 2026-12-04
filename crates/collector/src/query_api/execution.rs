//! Keep synchronous SQLite/ClickHouse reads off Tokio's request workers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use moka::sync::Cache;
use tokio::sync::Semaphore;

use crate::CollectorState;

const MAX_INSIGHTS_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct InsightsCacheKey {
    pub generation: (Option<u64>, Option<u64>),
    pub from: u64,
    pub to: u64,
    pub limit: u32,
    pub lag_threshold_ms: u64,
    pub high_upload_threshold_bytes: u64,
}

tokio::task_local! {
    // Each router owns its cache. The handler supplies a key while holding
    // the same backend lock used to read the projection.
    static INSIGHTS_CACHE: Cache<InsightsCacheKey, Bytes>;
}

pub(super) fn cached_insights<T: serde::Serialize>(
    key: InsightsCacheKey,
    build: impl FnOnce() -> Result<T, Response>,
) -> Response {
    let cached = INSIGHTS_CACHE
        .try_with(|cache| cache.get(&key))
        .ok()
        .flatten();
    let body = match cached {
        Some(body) => body,
        None => {
            let data = match build() {
                Ok(data) => data,
                Err(response) => return response,
            };
            let envelope = super::SuccessEnvelope {
                schema_version: super::SCHEMA_VERSION,
                data,
                pagination: None,
                precision: None,
            };
            let encoded = match serde_json::to_vec(&envelope) {
                Ok(encoded) if encoded.len() <= MAX_INSIGHTS_RESPONSE_BYTES => encoded,
                _ => return insights_response_unavailable(),
            };
            let body = Bytes::from(encoded);
            let _ = INSIGHTS_CACHE.try_with(|cache| cache.insert(key, body.clone()));
            body
        }
    };
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn insights_response_unavailable() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "insights response unavailable",
    )
        .into_response()
}

pub(super) fn wrap(router: Router<CollectorState>) -> Router<CollectorState> {
    let parallelism = std::thread::available_parallelism().map_or(1, usize::from);
    wrap_with_parallelism(router, parallelism)
}

fn wrap_with_parallelism(
    router: Router<CollectorState>,
    parallelism: usize,
) -> Router<CollectorState> {
    // A dashboard fetches several independent panels together. Reserve separate
    // capacity for analysis and status reads so a slow insight cannot stall
    // every page, including on one- and two-core hosts. All lanes stay bounded.
    let interactive_permits = Arc::new(Semaphore::new(parallelism.clamp(2, 4)));
    let analysis_permits = Arc::new(Semaphore::new(1));
    let status_permits = Arc::new(Semaphore::new(2));
    let insights = Cache::builder()
        .max_capacity(32)
        .time_to_live(Duration::from_secs(30))
        .build();
    router.route_layer(from_fn(move |request: Request, next: Next| {
        let permits = Arc::clone(match request.uri().path() {
            "/internal/insights" | "/internal/settings/diagnostics" => &analysis_permits,
            "/internal/overview" | "/internal/overview/status" | "/internal/settings/license" => {
                &status_permits
            }
            _ => &interactive_permits,
        });
        let insights = insights.clone();
        async move {
            if request.method() != Method::GET {
                return next.run(request).await;
            }
            if request.uri().path() != "/internal/insights" {
                return read(permits, request, next, None).await;
            }
            // One analysis slot serializes misses. Read and insert under
            // the backend lock so a response is always keyed to its own data.
            read(
                permits,
                request,
                next,
                Some(InsightsRead { cache: insights }),
            )
            .await
        }
    }))
}

struct InsightsRead {
    cache: Cache<InsightsCacheKey, Bytes>,
}

async fn read(
    permits: Arc<Semaphore>,
    request: Request,
    next: Next,
    insights: Option<InsightsRead>,
) -> Response {
    let started = Instant::now();
    // Do not log query strings: they may contain search terms or addresses.
    let path = request.uri().path().to_owned();
    let Ok(permit) = permits.acquire_owned().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let queue_wait = started.elapsed();
    let runtime = tokio::runtime::Handle::current();
    let response = match tokio::task::spawn_blocking(move || {
        // Retain the slot even if the client disconnects while SQLite is busy.
        let _permit = permit;
        runtime.block_on(async move {
            let Some(insights) = insights else {
                return next.run(request).await;
            };
            let response = INSIGHTS_CACHE
                .scope(insights.cache, next.run(request))
                .await;
            let (parts, body) = response.into_parts();
            match to_bytes(body, MAX_INSIGHTS_RESPONSE_BYTES).await {
                Ok(body) => Response::from_parts(parts, Body::from(body)),
                Err(error) => {
                    tracing::error!(%error, "could not buffer insights response");
                    insights_response_unavailable()
                }
            }
        })
    })
    .await
    {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(%error, "query worker failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    };
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_secs(1) {
        tracing::warn!(
            path = %path,
            queue_wait_ms = u64::try_from(queue_wait.as_millis()).unwrap_or(u64::MAX),
            elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            status = response.status().as_u16(),
            "slow query handler"
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use axum::routing::get;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;

    fn request(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_insights_do_not_queue_interactive_or_status_reads_on_two_cores() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let notify = Arc::clone(&entered);
        let (resume, wait) = std::sync::mpsc::channel();
        let wait = Arc::new(std::sync::Mutex::new(wait));
        let router = wrap_with_parallelism(
            Router::new()
                .route(
                    "/internal/insights",
                    get(move || {
                        let notify = Arc::clone(&notify);
                        let wait = Arc::clone(&wait);
                        async move {
                            notify.notify_one();
                            wait.lock()
                                .unwrap()
                                .recv_timeout(Duration::from_secs(2))
                                .unwrap();
                            StatusCode::OK
                        }
                    }),
                )
                .route("/internal/destinations", get(|| async { StatusCode::OK }))
                .route(
                    "/internal/settings/license",
                    get(|| async { StatusCode::OK }),
                ),
            2,
        )
        .with_state(CollectorState::new("test"));
        let slow = tokio::spawn(router.clone().oneshot(request("/internal/insights")));
        entered.notified().await;
        let fast = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                router.clone().oneshot(request("/internal/destinations")),
                router.oneshot(request("/internal/settings/license")),
            )
        })
        .await;
        resume.send(()).unwrap();
        assert_eq!(slow.await.unwrap().unwrap().status(), StatusCode::OK);
        let (destinations, license) = fast.expect("insights must not hold up other pages");
        assert_eq!(destinations.unwrap().status(), StatusCode::OK);
        assert_eq!(license.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn status_reads_have_capacity_when_both_interactive_slots_are_busy() {
        let entered = Arc::new(Semaphore::new(0));
        let notify = Arc::clone(&entered);
        let (resume, wait) = std::sync::mpsc::channel();
        let wait = Arc::new(std::sync::Mutex::new(wait));
        let router = wrap_with_parallelism(
            Router::new()
                .route(
                    "/internal/destinations",
                    get(move || {
                        let notify = Arc::clone(&notify);
                        let wait = Arc::clone(&wait);
                        async move {
                            notify.add_permits(1);
                            wait.lock()
                                .unwrap()
                                .recv_timeout(Duration::from_secs(2))
                                .unwrap();
                            StatusCode::OK
                        }
                    }),
                )
                .route(
                    "/internal/overview/status",
                    get(|| async { StatusCode::OK }),
                )
                .route("/internal/overview", get(|| async { StatusCode::OK })),
            2,
        )
        .with_state(CollectorState::new("test"));
        let first = tokio::spawn(
            router
                .clone()
                .oneshot(request("/internal/destinations?offset=0")),
        );
        let second = tokio::spawn(
            router
                .clone()
                .oneshot(request("/internal/destinations?offset=50")),
        );
        let started = tokio::time::timeout(Duration::from_secs(1), entered.acquire_many(2)).await;
        let fast = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                router.clone().oneshot(request("/internal/overview/status")),
                router.oneshot(request("/internal/overview?summary=true")),
            )
        })
        .await;
        resume.send(()).unwrap();
        resume.send(()).unwrap();
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
        assert!(
            started.is_ok(),
            "a two-core host must run both dashboard reads"
        );
        let (status, overview) = fast.expect("overview and status must have reserved capacity");
        assert_eq!(status.unwrap().status(), StatusCode::OK);
        assert_eq!(overview.unwrap().status(), StatusCode::OK);
    }

    fn test_cache_key(from: u64) -> InsightsCacheKey {
        InsightsCacheKey {
            generation: (None, None),
            from,
            to: 3,
            limit: 10,
            lag_threshold_ms: 0,
            high_upload_threshold_bytes: 0,
        }
    }

    #[tokio::test]
    async fn concurrent_insights_are_coalesced_and_time_bounds_are_part_of_the_key() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let router = wrap(Router::new().route(
            "/internal/insights",
            get(
                move |axum::extract::Query(query): axum::extract::Query<
                    std::collections::HashMap<String, u64>,
                >| {
                    let count = Arc::clone(&count);
                    async move {
                        let mut key = test_cache_key(query["from"]);
                        key.to = query["to"];
                        cached_insights(key, || {
                            count.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(20));
                            Ok(serde_json::json!([1]))
                        })
                    }
                },
            ),
        ))
        .with_state(CollectorState::new("test"));
        let (first, second) = tokio::join!(
            router
                .clone()
                .oneshot(request("/internal/insights?from=1&to=2")),
            router
                .clone()
                .oneshot(request("/internal/insights?from=1&to=2")),
        );
        assert_eq!(first.unwrap().status(), StatusCode::OK);
        assert_eq!(second.unwrap().status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        router
            .oneshot(request("/internal/insights?from=2&to=3"))
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_insights_are_not_cached() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let router = wrap(Router::new().route(
            "/internal/insights",
            get(move || {
                let count = Arc::clone(&count);
                async move {
                    cached_insights(test_cache_key(0), || {
                        if count.fetch_add(1, Ordering::SeqCst) == 0 {
                            Err(StatusCode::BAD_GATEWAY.into_response())
                        } else {
                            Ok(serde_json::json!([]))
                        }
                    })
                }
            }),
        ))
        .with_state(CollectorState::new("test"));
        assert_eq!(
            router
                .clone()
                .oneshot(request("/internal/insights"))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            router
                .clone()
                .oneshot(request("/internal/insights"))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            router
                .oneshot(request("/internal/insights"))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn synchronous_queries_do_not_block_the_async_runtime() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let notify = Arc::clone(&entered);
        let (resume, wait) = std::sync::mpsc::channel();
        let wait = Arc::new(std::sync::Mutex::new(wait));
        let router = wrap(Router::new().route(
            "/internal/traffic",
            get(move || {
                let notify = Arc::clone(&notify);
                let wait = Arc::clone(&wait);
                async move {
                    notify.notify_one();
                    wait.lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(2))
                        .unwrap();
                    StatusCode::OK
                }
            }),
        ))
        .with_state(CollectorState::new("test"));
        let heavy = tokio::spawn(router.oneshot(request("/internal/traffic")));
        entered.notified().await;
        // A timer must still run on this runtime's only async worker.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!heavy.is_finished());
        resume.send(()).unwrap();
        assert_eq!(heavy.await.unwrap().unwrap().status(), StatusCode::OK);
    }
}
