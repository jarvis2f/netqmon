use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::{BoxError, Router};
use futures_util::StreamExt;
use netqmon_protocol::PROTOCOL_VERSION;
use netqmon_protocol::quality as quality_protocol;
use netqmon_protocol::v1::{EnrollRequest, EnrollResponse, QualitySettings, QualityTarget};
use prost::Message;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

use super::{parse_json, test_state, test_ui_router, ui_policy_spec};
use crate::ui::auth::{CLEAR_SESSION_COOKIE, SESSION_COOKIE};
use crate::ui::listener::{Release, ReleaseCache};
use crate::ui::session::{SessionPayload, seal};
use crate::{CollectorState, hash_token, internal_router, ui, unix_time_ms};

const SECRET: &str = "01234567890123456789012345678901";
const ADMIN_ID: &str = "u";
const USERNAME: &str = "n";
const TOKEN: &str = "t";
const HOST: &str = "netqmon.test";
const ORIGIN: &str = "http://netqmon.test";

fn store_session(state: &CollectorState, expires_at_ms: u64) -> SessionPayload {
    let now = unix_time_ms();
    let mut state = state.lock();
    let storage = &mut state.storage;
    assert!(
        storage
            .create_admin(ADMIN_ID, USERNAME, "unused-test-password-hash", now)
            .unwrap()
    );
    storage
        .create_session(ADMIN_ID, &hash_token(TOKEN), now, expires_at_ms)
        .unwrap();
    SessionPayload {
        token: TOKEN.to_owned(),
        user_id: ADMIN_ID.to_owned(),
        username: USERNAME.to_owned(),
        expires_at_ms,
    }
}

fn live_cookie(state: &CollectorState) -> String {
    let payload = store_session(state, unix_time_ms() + 60 * 60 * 1000);
    cookie_header(&seal(&payload, SECRET).unwrap())
}

fn cookie_header(value: &str) -> String {
    format!("{SESSION_COOKIE}={value}")
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Response {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn assert_json(response: Response, status: StatusCode, body: Value) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(parse_json(response).await, body);
}

#[tokio::test]
async fn static_files_and_spa_fallback() {
    const INDEX: &str = "<main>netqmon UI</main>";
    const X_JS: &str = "console.log('netqmon UI');";
    let dist = tempdir().unwrap();
    fs::create_dir(dist.path().join("assets")).unwrap();
    fs::write(dist.path().join("index.html"), INDEX).unwrap();
    fs::write(dist.path().join("assets/x.js"), X_JS).unwrap();
    let app = test_ui_router(dist.path(), test_state());

    for (uri, cache_control, body) in [
        ("/assets/x.js", "public, max-age=31536000, immutable", X_JS),
        ("/clients/123", "no-cache", INDEX),
        ("/applications/protocol%3Atls", "no-cache", INDEX),
    ] {
        let response = get(&app, uri, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            cache_control,
            "{uri}"
        );
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            body,
            "{uri}"
        );
    }

    let missing_asset = get(&app, "/assets/missing.js", None).await;
    assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);
    let missing_cache = missing_asset.headers()[header::CACHE_CONTROL]
        .to_str()
        .unwrap();
    assert!(!missing_cache.contains("immutable"), "{missing_cache}");
    assert_eq!(missing_cache, "no-store");

    let missing_dist = tempdir().unwrap();
    let missing_dist_app = test_ui_router(&missing_dist.path().join("absent"), test_state());
    for (uri, expected_cache) in [("/assets/x.js", "no-store"), ("/netqmon", "no-cache")] {
        let response = get(&missing_dist_app, uri, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        let cache = response.headers()[header::CACHE_CONTROL].to_str().unwrap();
        assert!(!cache.contains("immutable"), "{uri}: {cache}");
        assert_eq!(cache, expected_cache, "{uri}");
    }
}

#[tokio::test]
async fn internal_routes_are_hidden_with_or_without_session() {
    let dist = tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<main>SPA fallback</main>").unwrap();
    let state = test_state();
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal.clone());

    for uri in ["/internal/health", "/internal/realtime/stream"] {
        assert_eq!(
            get(&internal, uri, None).await.status(),
            StatusCode::OK,
            "{uri}"
        );
        for cookie in [None, Some(cookie.as_str())] {
            assert_json(
                get(&app, uri, cookie).await,
                StatusCode::NOT_FOUND,
                json!({"error": "not_found"}),
            )
            .await;
        }
    }
}

#[tokio::test]
async fn auth_me_requires_a_valid_cookie_and_live_storage_session() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let app = ui::listener::router(
        dist.path(),
        state.clone(),
        Arc::from(SECRET),
        internal_router(state.clone()),
    );
    assert_json(
        get(&app, "/api/auth/status", None).await,
        StatusCode::OK,
        json!({"schema_version": 1, "data": {"setup_required": true}}),
    )
    .await;
    assert_json(
        get(&app, "/api/auth/me", None).await,
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    )
    .await;

    let mut payload = store_session(&state, unix_time_ms() + 60 * 60 * 1000);
    let signed = seal(&payload, SECRET).unwrap();
    let cookie = cookie_header(&signed);
    assert_json(
        get(&app, "/api/auth/me", Some(&cookie)).await,
        StatusCode::OK,
        json!({"user": {"id": ADMIN_ID, "username": USERNAME}}),
    )
    .await;

    payload.expires_at_ms = unix_time_ms() - 1;
    let expired = cookie_header(&seal(&payload, SECRET).unwrap());
    let (encoded, signature) = signed.split_once('.').unwrap();
    let replacement = if signature.starts_with('A') { 'B' } else { 'A' };
    let tampered = cookie_header(&format!("{encoded}.{replacement}{}", &signature[1..]));
    for invalid in [expired, tampered] {
        assert_json(
            get(&app, "/api/auth/me", Some(&invalid)).await,
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
        )
        .await;
    }
    assert_json(
        get(&app, "/api/auth/me", Some(&cookie)).await,
        StatusCode::OK,
        json!({"user": {"id": ADMIN_ID, "username": USERNAME}}),
    )
    .await;
    state
        .lock()
        .storage
        .delete_session(&hash_token(TOKEN))
        .unwrap();
    assert_json(
        get(&app, "/api/auth/me", Some(&cookie)).await,
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    )
    .await;
}

#[tokio::test]
async fn policy_creation_and_logout_require_same_origin() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let spec = ui_policy_spec(&state).await;
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);

    let create_policy = || {
        Request::post("/api/policies")
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
            .header(header::IF_MATCH, r#""rev:0""#)
            .header(header::CONTENT_TYPE, "application/json")
    };
    let logout = || {
        Request::post("/api/auth/logout")
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
    };

    for request in [
        create_policy().body(Body::from(spec.to_string())).unwrap(),
        logout().body(Body::empty()).unwrap(),
    ] {
        assert_json(
            app.clone().oneshot(request).await.unwrap(),
            StatusCode::FORBIDDEN,
            json!({"error": "invalid origin"}),
        )
        .await;
    }

    let created = app
        .clone()
        .oneshot(
            create_policy()
                .header(header::ORIGIN, ORIGIN)
                .body(Body::from(spec.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);

    let logged_out = app
        .clone()
        .oneshot(
            logout()
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logged_out.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        logged_out.headers()[header::SET_COOKIE],
        CLEAR_SESSION_COOKIE
    );
    assert_json(
        get(&app, "/api/auth/me", Some(&cookie)).await,
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    )
    .await;
}

#[tokio::test]
async fn overview_matches_direct_internal_response() {
    let dir = tempdir().unwrap();
    let state =
        CollectorState::open(super::ENROLLMENT_TOKEN, &dir.path().join("netqmon.db")).unwrap();
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dir.path(), state, Arc::from(SECRET), internal.clone());

    let ui = get(&app, "/api/overview", Some(&cookie)).await;
    let direct = get(&internal, "/internal/overview", None).await;
    assert_eq!(ui.status(), StatusCode::OK);
    assert_eq!(ui.status(), direct.status());
    assert_eq!(
        to_bytes(ui.into_body(), 64 * 1024).await.unwrap(),
        to_bytes(direct.into_body(), 64 * 1024).await.unwrap()
    );
}

#[tokio::test]
async fn api_errors_use_json_instead_of_spa_fallback() {
    let dist = tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<main>SPA fallback</main>").unwrap();
    let state = test_state();
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);
    assert_json(
        get(&app, "/api/foo", Some(&cookie)).await,
        StatusCode::NOT_FOUND,
        json!({"error": "unknown API resource"}),
    )
    .await;
    for dot_path in ["/api/clients/..", "/api/overview/%2e%2e/health"] {
        assert_json(
            get(&app, dot_path, Some(&cookie)).await,
            StatusCode::NOT_FOUND,
            json!({"error": "unknown API resource"}),
        )
        .await;
    }
    let patch = Request::patch("/api/clients/x")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_json(
        app.oneshot(patch).await.unwrap(),
        StatusCode::METHOD_NOT_ALLOWED,
        json!({"error": "method not allowed"}),
    )
    .await;
}

#[tokio::test]
async fn realtime_stream_forwards_only_true_parameters() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone()).layer(middleware::from_fn(
        |request: Request, next: Next| async move {
            assert_eq!(request.uri().path(), "/internal/realtime/stream");
            assert_eq!(request.uri().query(), Some("summary=true"));
            next.run(request).await
        },
    ));
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);

    for uri in [
        "/api/realtime?summary=true",
        "/api/realtime?summary=true&status_only=false",
    ] {
        let timeout = Duration::from_secs(5);
        let response = tokio::time::timeout(timeout, get(&app, uri, Some(&cookie)))
            .await
            .expect("SSE headers should arrive without buffering the stream");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-cache, no-transform"
        );
        assert_eq!(response.headers()["x-accel-buffering"], "no");
        let mut stream = response.into_body().into_data_stream();
        let first = tokio::time::timeout(timeout, stream.next())
            .await
            .expect("SSE snapshot should arrive promptly")
            .expect("SSE stream ended before the snapshot")
            .unwrap();
        assert!(first.starts_with(b"event: snapshot\n"), "{first:?}");
    }
}

#[tokio::test]
async fn releases_rejects_requests_without_a_session() {
    let dist = tempdir().unwrap();
    let app = test_ui_router(dist.path(), test_state());
    assert_json(
        get(&app, "/api/system/releases", None).await,
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    )
    .await;
}

const RELEASES_CACHE_SECONDS: u64 = 6 * 60 * 60;
const RELEASES_COOLDOWN_SECONDS: u64 = 60 * 60;
const RELEASE_VERSION: &str = "1.2.3";
const RELEASE_URL: &str = "https://github.com/jarvis2f/netqmon/releases/tag/v1.2.3";

struct ReleasesListener {
    app: Router,
    cookie: String,
    elapsed: Arc<AtomicU64>,
    fetches: Arc<AtomicUsize>,
    _dist: TempDir,
}

impl ReleasesListener {
    fn new<const N: usize>(results: [Result<Vec<Release>, BoxError>; N]) -> Self {
        let dist = tempdir().unwrap();
        let state = test_state();
        let cookie = live_cookie(&state);
        let internal = internal_router(state.clone());
        let elapsed = Arc::new(AtomicU64::new(0));
        let fetches = Arc::new(AtomicUsize::new(0));
        let clock = elapsed.clone();
        let calls = fetches.clone();
        let results = Mutex::new(VecDeque::from(results));
        let started_at = Instant::now();
        let cache = Arc::new(ReleaseCache::new(
            move || {
                calls.fetch_add(1, Ordering::Relaxed);
                let result = results
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected fetch");
                Box::pin(async move { result })
            },
            move || started_at + Duration::from_secs(clock.load(Ordering::Relaxed)),
        ));
        let app = ui::listener::router_with_releases(
            dist.path(),
            state,
            Arc::from(SECRET),
            internal,
            Some(cache),
        );
        Self {
            app,
            cookie,
            elapsed,
            fetches,
            _dist: dist,
        }
    }

    async fn assert_at(&self, seconds: u64, status: StatusCode, body: Value, fetches: usize) {
        self.elapsed.store(seconds, Ordering::Relaxed);
        assert_json(
            get(&self.app, "/api/system/releases", Some(&self.cookie)).await,
            status,
            body,
        )
        .await;
        assert_eq!(
            self.fetches.load(Ordering::Relaxed),
            fetches,
            "at {seconds}s"
        );
    }
}

fn release_fixture() -> Vec<Release> {
    vec![Release {
        version: RELEASE_VERSION.to_owned(),
        url: RELEASE_URL.to_owned(),
    }]
}

fn releases_fixture_json() -> Value {
    json!({"data": {"releases": [{"version": RELEASE_VERSION, "url": RELEASE_URL}]}})
}

#[tokio::test]
async fn releases_fetches_once_on_first_authenticated_request() {
    let listener = ReleasesListener::new([Ok(release_fixture())]);
    listener
        .assert_at(0, StatusCode::OK, releases_fixture_json(), 1)
        .await;
}

#[tokio::test]
async fn releases_serves_cached_results_for_six_hours() {
    let listener = ReleasesListener::new([Ok(release_fixture()), Ok(vec![])]);
    for seconds in [0, RELEASES_CACHE_SECONDS - 1] {
        listener
            .assert_at(seconds, StatusCode::OK, releases_fixture_json(), 1)
            .await;
    }
    listener
        .assert_at(
            RELEASES_CACHE_SECONDS,
            StatusCode::OK,
            json!({"data": {"releases": []}}),
            2,
        )
        .await;
}

#[tokio::test]
async fn releases_serves_last_known_good_during_one_hour_cooldown() {
    let listener = ReleasesListener::new([
        Ok(release_fixture()),
        Err("fake upstream failure".into()),
        Ok(vec![]),
    ]);
    for (seconds, fetches) in [
        (0, 1),
        (RELEASES_CACHE_SECONDS, 2),
        (RELEASES_CACHE_SECONDS + RELEASES_COOLDOWN_SECONDS - 1, 2),
    ] {
        listener
            .assert_at(seconds, StatusCode::OK, releases_fixture_json(), fetches)
            .await;
    }
    listener
        .assert_at(
            RELEASES_CACHE_SECONDS + RELEASES_COOLDOWN_SECONDS,
            StatusCode::OK,
            json!({"data": {"releases": []}}),
            3,
        )
        .await;
}

#[tokio::test]
async fn releases_returns_503_without_last_known_good_until_retry() {
    let listener =
        ReleasesListener::new([Err("fake upstream failure".into()), Ok(release_fixture())]);
    for seconds in [0, RELEASES_COOLDOWN_SECONDS - 1] {
        listener
            .assert_at(
                seconds,
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "release_check_unavailable"}),
                1,
            )
            .await;
    }
    listener
        .assert_at(
            RELEASES_COOLDOWN_SECONDS,
            StatusCode::OK,
            releases_fixture_json(),
            2,
        )
        .await;
}

#[tokio::test]
async fn auth_me_accepts_cookie_signed_by_legacy_javascript() {
    // Generated by the legacy sealSession with the P1B-1 vector's secret and fields.
    // Its 1970 expiry is replaced with 2100-01-01 to exercise live cookie verification.
    const LEGACY_SESSION: &str = concat!(
        "eyJ0b2tlbiI6InQiLCJ1c2VySWQiOiJ1IiwidXNlcm5hbWUiOiJuIiwiZXhwaXJlc0F0Ijo0MTAyNDQ0ODAwMDAwfQ",
        ".1oP6xrqFk6JyMozFpTup_bSvrwvazNKH0UGEI9i4jGM"
    );
    let dist = tempdir().unwrap();
    let state = test_state();
    store_session(&state, 4_102_444_800_000);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);
    assert_json(
        get(&app, "/api/auth/me", Some(&cookie_header(LEGACY_SESSION))).await,
        StatusCode::OK,
        json!({"user": {"id": ADMIN_ID, "username": USERNAME}}),
    )
    .await;
}

#[tokio::test]
async fn same_origin_normalizes_forwarded_headers_and_default_ports() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let spec = ui_policy_spec(&state).await;
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);

    let post_policy = Request::post("/api/policies")
        .header("x-forwarded-proto", "https, http")
        .header("x-forwarded-host", "example.com,,internal")
        .header(header::HOST, "ignored.internal")
        .header(header::ORIGIN, "https://EXAMPLE.com:443")
        .header(header::COOKIE, &cookie)
        .header(header::IF_MATCH, r#""rev:0""#)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(spec.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(post_policy).await.unwrap().status(),
        StatusCode::CREATED
    );

    for bad_origin in ["http://netqmon.test:bad", "http://netqmon.test:65536"] {
        let rejected = Request::post("/api/policies")
            .header(header::HOST, HOST)
            .header(header::ORIGIN, bad_origin)
            .header(header::COOKIE, &cookie)
            .header(header::IF_MATCH, r#""rev:0""#)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(spec.to_string()))
            .unwrap();
        assert_json(
            app.clone().oneshot(rejected).await.unwrap(),
            StatusCode::FORBIDDEN,
            json!({"error": "invalid origin"}),
        )
        .await;
    }

    let logout_empty_xfh = Request::post("/api/auth/logout")
        .header("x-forwarded-host", "  ")
        .header(header::HOST, "H")
        .header(header::ORIGIN, "http://h:80")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(logout_empty_xfh).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn asset_subdirectories_do_not_redirect_or_fallback_to_spa() {
    const INDEX: &str = "<main>netqmon UI</main>";
    const SUB_JS: &str = "console.log('sub');";
    let dist = tempdir().unwrap();
    fs::create_dir_all(dist.path().join("assets/sub")).unwrap();
    fs::write(dist.path().join("index.html"), INDEX).unwrap();
    fs::write(
        dist.path().join("assets/sub/index.html"),
        "<p>dir index</p>",
    )
    .unwrap();
    fs::write(dist.path().join("assets/sub/chunk.js"), SUB_JS).unwrap();
    fs::write(dist.path().join("assets/x.js"), SUB_JS).unwrap();
    let app = test_ui_router(dist.path(), test_state());

    for dir_path in ["/assets", "/assets/", "/assets/sub", "/assets/sub/"] {
        let response = get(&app, dir_path, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{dir_path}");
        assert!(
            !response.headers().contains_key(header::LOCATION),
            "{dir_path}"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{dir_path}"
        );
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert!(
            !body.windows(INDEX.len()).any(|w| w == INDEX.as_bytes()),
            "{dir_path}"
        );
    }

    for rejected_path in [
        "/%61ssets",
        "/%61ssets/sub",
        "/%61ssets/missing.js",
        "/%61ssets/x.js",
        "/assets/%78.js",
        "/%61ssets/%FF",
        "//assets/sub",
        "/./assets/sub",
        "/%2e/assets/sub",
        "//%61ssets/missing.js",
        "/.//./assets/x.js",
        "/assets/missing%2",
        "/applications/%FF",
    ] {
        let response = get(&app, rejected_path, None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{rejected_path}");
        assert!(
            !response.headers().contains_key(header::LOCATION),
            "{rejected_path}"
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{rejected_path}"
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/json",
            "{rejected_path}"
        );
        assert_eq!(
            parse_json(response).await,
            json!({"error": "not_found"}),
            "{rejected_path}"
        );
    }

    let file = get(&app, "/assets/sub/chunk.js", None).await;
    assert_eq!(file.status(), StatusCode::OK);
    assert_eq!(
        file.headers()[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(to_bytes(file.into_body(), 1024).await.unwrap(), SUB_JS);
}

async fn enroll_quality_gateway(state: &CollectorState) -> String {
    let request = EnrollRequest {
        enrollment_token: super::ENROLLMENT_TOKEN.to_owned(),
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        boot_id: "quality-ui-boot".to_owned(),
        gateway_name: "quality-ui-gateway".to_owned(),
    };
    let public = crate::public_router(state.clone());
    let response = public
        .oneshot(
            Request::post("/v1/ingest/enroll")
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(Body::from(request.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    EnrollResponse::decode(body.as_ref()).unwrap().gateway_id
}

async fn submit_credentials(app: &Router, path: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::HOST, HOST)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "strongpassword12"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    set_cookie.split(';').next().unwrap().to_owned()
}

fn active_quality_settings(upload_bps: u64, download_bps: u64) -> Value {
    json!(QualitySettings {
        enabled: true,
        passive_enabled: true,
        active_enabled: true,
        upload_bps,
        download_bps,
        targets: vec![QualityTarget {
            id: "target-1".to_owned(),
            label: "HTTPS probe".to_owned(),
            host: "example.com".to_owned(),
            family: "ipv4".to_owned(),
            method: "https".to_owned(),
            port: 443,
            path: "health".to_owned(),
            interval_seconds: 10,
            timeout_ms: 200,
            enabled: true,
            confirmed: true,
        }],
        ..QualitySettings::default()
    })
}

fn quality_put_request(
    uri: &str,
    cookie: &str,
    origin: Option<&str>,
    revision_header: Option<(&str, &str)>,
    body: &Value,
) -> Request<Body> {
    let mut request = Request::builder()
        .method("PUT")
        .uri(uri)
        .header(header::HOST, HOST)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    if let Some((name, value)) = revision_header {
        request = request.header(name, value);
    }
    request.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn quality_api_requires_ui_session_and_rejects_cross_origin_mutations() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let gateway_id = enroll_quality_gateway(&state).await;
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);

    for cookie in [None, Some("netqmon_session=invalid")] {
        assert_json(
            get(&app, "/api/quality/status", cookie).await,
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
        )
        .await;
    }

    let cookie = submit_credentials(&app, "/api/auth/setup").await;
    let status = get(&app, "/api/quality/status", Some(&cookie)).await;
    assert_eq!(status.status(), StatusCode::OK);
    assert_eq!(status.headers()[header::CONTENT_TYPE], "application/json");
    let status_body = parse_json(status).await;
    assert_eq!(status_body["data"]["gateway_id"], gateway_id);
    assert_eq!(status_body["data"]["pro"], false);
    assert_json(
        get(&app, "/internal/quality/status", Some(&cookie)).await,
        StatusCode::NOT_FOUND,
        json!({"error": "not_found"}),
    )
    .await;

    let logged_out = app
        .clone()
        .oneshot(
            Request::post("/api/auth/logout")
                .header(header::HOST, HOST)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logged_out.status(), StatusCode::NO_CONTENT);
    assert_json(
        get(&app, "/api/quality/status", Some(&cookie)).await,
        StatusCode::UNAUTHORIZED,
        json!({"error": "unauthorized"}),
    )
    .await;

    let cookie = submit_credentials(&app, "/api/auth/login").await;
    assert_eq!(
        get(&app, "/api/quality/status", Some(&cookie))
            .await
            .status(),
        StatusCode::OK
    );

    let config_uri = format!("/api/quality/config?gateway_id={gateway_id}");
    let settings = active_quality_settings(1_000, 2_000);
    for origin in [None, Some("http://evil.test")] {
        let response = app
            .clone()
            .oneshot(quality_put_request(
                &config_uri,
                &cookie,
                origin,
                Some((header::IF_MATCH.as_str(), "0")),
                &settings,
            ))
            .await
            .unwrap();
        assert_json(
            response,
            StatusCode::FORBIDDEN,
            json!({"error": "invalid origin"}),
        )
        .await;
    }
    let config = get(&app, &config_uri, Some(&cookie)).await;
    assert_eq!(config.status(), StatusCode::OK);
    let config = parse_json(config).await;
    assert_eq!(config["data"]["revision"], 0);
    assert_eq!(
        config["data"]["desired"],
        json!(quality_protocol::defaults())
    );
}

#[tokio::test]
async fn quality_config_put_forwards_if_match_and_reports_revision_conflicts() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let gateway_id = enroll_quality_gateway(&state).await;
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);
    let config_uri = format!("/api/quality/config?gateway_id={gateway_id}");

    let initial = get(&app, &config_uri, Some(&cookie)).await;
    assert_eq!(initial.status(), StatusCode::OK);
    let initial = parse_json(initial).await;
    assert_eq!(initial["data"]["revision"], 0);
    assert_eq!(
        initial["data"]["desired"],
        json!(quality_protocol::defaults())
    );

    let settings = active_quality_settings(1_000, 2_000);
    let missing = app
        .clone()
        .oneshot(quality_put_request(
            &config_uri,
            &cookie,
            Some(ORIGIN),
            None,
            &settings,
        ))
        .await
        .unwrap();
    assert_json(
        missing,
        StatusCode::PRECONDITION_REQUIRED,
        json!({"error": "expected_revision_required", "code": "expected_revision_required"}),
    )
    .await;

    let updated = app
        .clone()
        .oneshot(quality_put_request(
            &config_uri,
            &cookie,
            Some(ORIGIN),
            Some((header::IF_MATCH.as_str(), "0")),
            &settings,
        ))
        .await
        .unwrap();
    assert_eq!(updated.status(), StatusCode::OK);
    assert_eq!(updated.headers()[header::CONTENT_TYPE], "application/json");
    let updated = parse_json(updated).await;
    assert_eq!(updated["schema_version"], 1);
    assert_eq!(updated["data"]["revision"], 1);
    assert_eq!(updated["data"]["desired"], settings);

    let next = active_quality_settings(3_000, 4_000);
    let stale = app
        .clone()
        .oneshot(quality_put_request(
            &config_uri,
            &cookie,
            Some(ORIGIN),
            Some((header::IF_MATCH.as_str(), "0")),
            &next,
        ))
        .await
        .unwrap();
    assert_json(
        stale,
        StatusCode::CONFLICT,
        json!({"error": "revision_conflict", "code": "revision_conflict"}),
    )
    .await;
    let unchanged = get(&app, &config_uri, Some(&cookie)).await;
    assert_eq!(unchanged.status(), StatusCode::OK);
    let unchanged = parse_json(unchanged).await;
    assert_eq!(unchanged["data"]["revision"], 1);
    assert_eq!(unchanged["data"]["desired"], settings);

    let expected_revision = app
        .clone()
        .oneshot(quality_put_request(
            &config_uri,
            &cookie,
            Some(ORIGIN),
            Some(("x-expected-quality-revision", "1")),
            &next,
        ))
        .await
        .unwrap();
    assert_eq!(expected_revision.status(), StatusCode::OK);
    let expected_revision = parse_json(expected_revision).await;
    assert_eq!(expected_revision["data"]["revision"], 2);
    assert_eq!(expected_revision["data"]["desired"], next);
}

#[tokio::test]
async fn quality_api_enforces_pro_boundaries_and_protocol_application_ids() {
    let dist = tempdir().unwrap();
    let state = test_state();
    let gateway_id = enroll_quality_gateway(&state).await;
    let cookie = live_cookie(&state);
    let internal = internal_router(state.clone());
    let app = ui::listener::router(dist.path(), state, Arc::from(SECRET), internal);

    let status = get(&app, "/api/quality/status", Some(&cookie)).await;
    assert_eq!(status.status(), StatusCode::OK);
    let status = parse_json(status).await;
    assert_eq!(status["data"]["gateway_id"], gateway_id);
    assert_eq!(status["data"]["pro"], false);

    for uri in [
        "/api/quality/applications",
        "/api/quality/applications/protocol%3Atls",
        "/api/quality/applications/protocol:https",
        "/api/quality/events",
        "/api/quality/overview?application_id=protocol%3Atls",
        "/api/quality/overview?application_id=app-1",
    ] {
        assert_json(
            get(&app, uri, Some(&cookie)).await,
            StatusCode::FORBIDDEN,
            json!({"error": "quality_pro_required", "code": "quality_pro_required"}),
        )
        .await;
    }

    for uri in [
        "/api/quality/clients/protocol%3Atls",
        "/api/quality/applications/protocol%3Atls%2Fevil",
        "/api/quality/applications/protocol%3A",
    ] {
        assert_json(
            get(&app, uri, Some(&cookie)).await,
            StatusCode::NOT_FOUND,
            json!({"error": "unknown API resource"}),
        )
        .await;
    }

    let config_uri = format!("/api/quality/config?gateway_id={gateway_id}");
    for field in [
        "deep_enabled",
        "retransmission_enabled",
        "congestion_enabled",
    ] {
        let mut settings = active_quality_settings(0, 0);
        settings
            .as_object_mut()
            .unwrap()
            .insert(field.to_owned(), json!(true));
        let response = app
            .clone()
            .oneshot(quality_put_request(
                &config_uri,
                &cookie,
                Some(ORIGIN),
                Some((header::IF_MATCH.as_str(), "0")),
                &settings,
            ))
            .await
            .unwrap();
        assert_json(
            response,
            StatusCode::FORBIDDEN,
            json!({"error": "quality_pro_required", "code": "quality_pro_required"}),
        )
        .await;
    }
    let config = get(&app, &config_uri, Some(&cookie)).await;
    assert_eq!(config.status(), StatusCode::OK);
    let config = parse_json(config).await;
    assert_eq!(config["data"]["revision"], 0);
    assert_eq!(
        config["data"]["desired"],
        json!(quality_protocol::defaults())
    );
}
