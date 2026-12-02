use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{BoxError, Json, Router};
use futures_util::future::BoxFuture;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;

const RELEASE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
const RETRY_DELAY: Duration = Duration::from_secs(60 * 60);
const RELEASES_API: &str = "https://api.github.com/repos/jarvis2f/netqmon/releases?per_page=100";
const RELEASE_TAG_URL: &str = "https://github.com/jarvis2f/netqmon/releases/tag";

static VERSION_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\Av?(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",
        r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?",
        r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\z",
    ))
    .expect("the version tag pattern is valid")
});

#[derive(Serialize)]
pub(crate) struct Release {
    pub(crate) version: String,
    pub(crate) url: String,
}

type FetchResult = Result<Vec<Release>, BoxError>;
type Fetch = dyn Fn() -> BoxFuture<'static, FetchResult> + Send + Sync;

#[derive(Default)]
struct CacheState {
    last_success: Option<(Instant, Vec<Release>)>,
    retry_after: Option<Instant>,
}

pub(crate) struct ReleaseCache {
    state: Mutex<CacheState>,
    fetch: Box<Fetch>,
    now: Box<dyn Fn() -> Instant + Send + Sync>,
}

impl ReleaseCache {
    pub(crate) fn new(
        fetch: impl Fn() -> BoxFuture<'static, FetchResult> + Send + Sync + 'static,
        now: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            state: Mutex::default(),
            fetch: Box::new(fetch),
            now: Box::new(now),
        }
    }
}

pub(super) fn router() -> Router {
    router_with(Arc::new(ReleaseCache::new(
        || Box::pin(fetch_github_releases()),
        Instant::now,
    )))
}

pub(super) fn router_with(cache: Arc<ReleaseCache>) -> Router {
    Router::new()
        .route("/api/system/releases", get(releases))
        .with_state(cache)
}

async fn releases(State(cache): State<Arc<ReleaseCache>>) -> Response {
    // Hold the async mutex across the refresh to coalesce concurrent release checks.
    let mut state = cache.state.lock().await;
    let now = (cache.now)();
    let fresh = state
        .last_success
        .as_ref()
        .is_some_and(|(fetched_at, _)| now.duration_since(*fetched_at) < RELEASE_TTL);
    let cooling_down = state
        .retry_after
        .is_some_and(|retry_after| now < retry_after);
    if !fresh && !cooling_down {
        let result = (cache.fetch)().await;
        let completed_at = (cache.now)();
        match result {
            Ok(releases) => {
                state.last_success = Some((completed_at, releases));
                state.retry_after = None;
            }
            Err(error) => {
                tracing::debug!(%error, "could not check GitHub releases");
                state.retry_after = Some(completed_at + RETRY_DELAY);
            }
        }
    }
    match &state.last_success {
        Some((_, releases)) => Json(json!({ "data": { "releases": releases } })).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "release_check_unavailable" })),
        )
            .into_response(),
    }
}

async fn fetch_github_releases() -> FetchResult {
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent(concat!("netqmon-collector/", env!("CARGO_PKG_VERSION")))
        .build()?
        .get(RELEASES_API)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("GitHub releases returned HTTP {}", response.status()).into());
    }
    let values = response.json::<Vec<Value>>().await?;
    Ok(values.iter().filter_map(map_release).collect())
}

fn map_release(value: &Value) -> Option<Release> {
    if value.get("draft")?.as_bool()? {
        return None;
    }
    let tag = value.get("tag_name")?.as_str()?;
    let captures = VERSION_TAG.captures(tag)?;
    if captures.get(1).is_some_and(|prerelease| {
        prerelease.as_str().split('.').any(|part| {
            part.len() > 1
                && part.starts_with('0')
                && part.bytes().all(|byte| byte.is_ascii_digit())
        })
    }) {
        return None;
    }
    // Of the characters admitted by VERSION_TAG, encodeURIComponent only escapes '+'.
    Some(Release {
        version: tag.strip_prefix('v').unwrap_or(tag).to_owned(),
        url: format!("{RELEASE_TAG_URL}/{}", tag.replace('+', "%2B")),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use axum::body::to_bytes;

    use super::*;

    fn scripted_cache<const N: usize>(
        results: [FetchResult; N],
    ) -> (Arc<ReleaseCache>, Arc<AtomicU64>, Arc<AtomicUsize>) {
        let started_at = Instant::now();
        let elapsed = Arc::new(AtomicU64::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let fake_time = elapsed.clone();
        let fetch_calls = calls.clone();
        let results = StdMutex::new(VecDeque::from(results));
        let cache = ReleaseCache::new(
            move || {
                fetch_calls.fetch_add(1, Ordering::Relaxed);
                let result = results.lock().unwrap().pop_front().unwrap();
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    result
                })
            },
            move || started_at + Duration::from_secs(fake_time.load(Ordering::Relaxed)),
        );
        (Arc::new(cache), elapsed, calls)
    }

    async fn assert_response(response: Response, status: StatusCode, body: &Value) {
        assert_eq!(response.status(), status);
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&serde_json::from_slice::<Value>(&bytes).unwrap(), body);
    }

    #[tokio::test]
    async fn releases_coalesces_refreshes_and_serves_last_known_good_during_cooldown() {
        let good = json!({"data": {"releases": [{"version": "1.2.3", "url": "https://github.com/jarvis2f/netqmon/releases/tag/v1.2.3"}]}});
        let (cache, elapsed, calls) = scripted_cache([
            Ok(vec![
                map_release(&json!({"draft": false, "tag_name": "v1.2.3"})).unwrap(),
            ]),
            Err("fake upstream failure".into()),
            Ok(vec![]),
        ]);

        let (first, concurrent) = tokio::join!(
            releases(State(cache.clone())),
            releases(State(cache.clone()))
        );
        assert_response(first, StatusCode::OK, &good).await;
        assert_response(concurrent, StatusCode::OK, &good).await;
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        for (seconds, expected_calls) in [
            (RELEASE_TTL.as_secs() - 1, 1),
            (RELEASE_TTL.as_secs(), 2),
            ((RELEASE_TTL + RETRY_DELAY).as_secs() - 1, 2),
        ] {
            elapsed.store(seconds, Ordering::Relaxed);
            assert_response(releases(State(cache.clone())).await, StatusCode::OK, &good).await;
            assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
        }

        elapsed.store((RELEASE_TTL + RETRY_DELAY).as_secs(), Ordering::Relaxed);
        assert_response(
            releases(State(cache.clone())).await,
            StatusCode::OK,
            &json!({"data": {"releases": []}}),
        )
        .await;
        assert_response(
            releases(State(cache)).await,
            StatusCode::OK,
            &json!({"data": {"releases": []}}),
        )
        .await;
        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn releases_without_last_known_good_returns_503_until_retry_succeeds() {
        let (cache, elapsed, calls) =
            scripted_cache([Err("fake upstream failure".into()), Ok(vec![])]);
        for seconds in [0, RETRY_DELAY.as_secs() - 1] {
            elapsed.store(seconds, Ordering::Relaxed);
            assert_response(
                releases(State(cache.clone())).await,
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({"error": "release_check_unavailable"}),
            )
            .await;
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }

        elapsed.store(RETRY_DELAY.as_secs(), Ordering::Relaxed);
        assert_response(
            releases(State(cache)).await,
            StatusCode::OK,
            &json!({"data": {"releases": []}}),
        )
        .await;
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn releases_match_legacy_tag_validation_and_mapping() {
        let values = [
            json!({"draft": false, "tag_name": "v1.2.3-beta.10+build.01", "prerelease": true, "html_url": "https://example.test/ignored"}),
            json!({"draft": false, "tag_name": "18446744073709551616.0.0"}),
            json!({"draft": true, "tag_name": "v1.2.3"}),
            json!({"tag_name": "v1.2.3"}),
            json!({"draft": "false", "tag_name": "v1.2.3"}),
            json!({"draft": false, "tag_name": 123}),
            json!({"draft": false, "tag_name": "v1.02.3"}),
            json!({"draft": false, "tag_name": "v1.2.3-beta.01"}),
            json!({"draft": false, "tag_name": "v1.2.3\n"}),
            Value::Null,
        ];
        let mapped: Vec<_> = values.iter().filter_map(map_release).collect();
        assert_eq!(
            json!(mapped),
            json!([
                {"version": "1.2.3-beta.10+build.01", "url": "https://github.com/jarvis2f/netqmon/releases/tag/v1.2.3-beta.10%2Bbuild.01"},
                {"version": "18446744073709551616.0.0", "url": "https://github.com/jarvis2f/netqmon/releases/tag/18446744073709551616.0.0"},
            ])
        );
    }
}
