use super::*;

#[tokio::test]
async fn auth_status_reports_setup_required_initially() {
    let router = internal_router(test_state());
    let response = router.oneshot(auth_status_request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["setup_required"], true);
}

#[tokio::test]
async fn auth_http_rejections_keep_status_and_body_bytes() {
    let router = internal_router(test_state());
    for path in ["/internal/auth/setup", "/internal/auth/login"] {
        for (content_type, body, expected_status, expected_body) in [
            (
                None,
                "{}",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Expected request with `Content-Type: application/json`",
            ),
            (
                Some("application/json"),
                "{",
                StatusCode::BAD_REQUEST,
                "Failed to parse the request body as JSON: EOF while parsing an object at line 1 column 1",
            ),
            (
                Some("application/json"),
                "{}",
                StatusCode::UNPROCESSABLE_ENTITY,
                "Failed to deserialize the JSON body into the target type: missing field `username` at line 1 column 2",
            ),
        ] {
            let mut request = Request::builder().method("POST").uri(path);
            if let Some(content_type) = content_type {
                request = request.header(CONTENT_TYPE, content_type);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status, "{path}");
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            assert_eq!(body.as_ref(), expected_body.as_bytes(), "{path}");
        }
    }

    for (request, expected_status, expected_body) in [
        (
            auth_login_request("", ""),
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"code":"invalid_login","message":"invalid username or password"},"schema_version":1}"#,
        ),
        (
            auth_verify_request("invalid-token"),
            StatusCode::UNAUTHORIZED,
            r#"{"error":{"code":"unauthorized","message":"a valid session is required"},"schema_version":1}"#,
        ),
        (
            auth_logout_request("invalid-token"),
            StatusCode::NO_CONTENT,
            "",
        ),
    ] {
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), expected_status);
        let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), expected_body.as_bytes());
    }
}

#[tokio::test]
async fn setup_creates_admin_and_blocks_duplicate() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "strongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(!json["data"]["session_token"].as_str().unwrap().is_empty());
    assert!(!json["data"]["user"]["id"].as_str().unwrap().is_empty());
    assert_eq!(json["data"]["user"]["username"], "admin");
    assert!(json["data"]["expires_at"].as_u64().unwrap() > 0);

    let response = router.clone().oneshot(auth_status_request()).await.unwrap();
    let json = parse_json(response).await;
    assert_eq!(json["data"]["setup_required"], false);

    let response = router
        .oneshot(auth_setup_request("admin2", "anotherpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "setup_complete");
}

#[tokio::test]
async fn setup_validates_credential_requirements() {
    let router = internal_router(test_state());

    let response = router
        .clone()
        .oneshot(auth_setup_request("ab", "strongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "invalid_credentials");

    let response = router
        .oneshot(auth_setup_request("admin", "short"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn login_with_valid_credentials_issues_session() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = router
        .clone()
        .oneshot(auth_login_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(!json["data"]["session_token"].as_str().unwrap().is_empty());
    assert_eq!(json["data"]["user"]["username"], "admin");
}

#[tokio::test]
async fn login_with_invalid_credentials_returns_unauthorized() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = router
        .clone()
        .oneshot(auth_login_request("admin", "wrongpassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "invalid_login");

    let response = router
        .oneshot(auth_login_request("nonexistent", "somepassword12"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn verify_with_valid_session_returns_user_info() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    let json = parse_json(response).await;
    let token = json["data"]["session_token"].as_str().unwrap().to_owned();

    let response = router
        .clone()
        .oneshot(auth_verify_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["user"]["username"], "admin");
    assert!(json["data"]["expires_at"].as_u64().unwrap() > 0);

    let response = router
        .oneshot(auth_verify_request("invalid-token"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_invalidates_session() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(auth_setup_request("admin", "correcthorsebattery"))
        .await
        .unwrap();
    let json = parse_json(response).await;
    let token = json["data"]["session_token"].as_str().unwrap().to_owned();

    let response = router
        .clone()
        .oneshot(auth_verify_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let response = router
        .clone()
        .oneshot(auth_logout_request(&token))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = router.oneshot(auth_verify_request(&token)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn settings_retention_endpoints_and_manual_run() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/retention")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["flow_sessions_days"], 7);
    assert_eq!(json["data"]["dns_days"], 0);
    assert_eq!(json["data"]["minute_days"], 1);
    assert_eq!(json["data"]["hour_days"], 7);
    assert_eq!(json["data"]["day_days"], 30);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"flow_sessions_days":7,"dns_days":7,"minute_days":0,"hour_days":30,"day_days":0}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/settings/retention")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"flow_sessions_days":14,"dns_days":3,"minute_days":60,"hour_days":180,"day_days":730}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["flow_sessions_days"], 14);
    assert_eq!(json["data"]["dns_days"], 3);
    assert_eq!(json["data"]["minute_days"], 60);
    assert_eq!(json["data"]["hour_days"], 180);
    assert_eq!(json["data"]["day_days"], 730);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/retention")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["flow_sessions_days"], 14);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/retention/run")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["data"]["status"], "completed");
}

#[tokio::test]
async fn settings_icon_cache_endpoints_report_and_clear_stats() {
    let router = internal_router(test_state());

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/icon-cache")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["entry_count"], 0);
    assert_eq!(json["weighted_size_bytes"], 0);
    assert_eq!(json["capacity_bytes"], 32 * 1024 * 1024);
    assert_eq!(json["positive_ttl_seconds"], 30 * 24 * 60 * 60);
    assert_eq!(json["negative_ttl_seconds"], 60 * 60);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/icon-cache/clear")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["entry_count"], 0);
    assert_eq!(json["weighted_size_bytes"], 0);
}

#[tokio::test]
async fn settings_rules_reload_endpoint() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/rules/reload")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["application_count"], 3);
    assert_eq!(json["data"]["selfhost_application_count"], 1);
    assert_eq!(json["data"]["client_count"], 1);
    assert_eq!(json["data"]["protocol_count"], 2);
    assert_eq!(json["data"]["rule_version"], "test-rule-version");
    assert!(json["data"]["updated_at_unix_ms"].as_u64().unwrap() > 0);
    assert!(json["data"]["reloaded_at"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn settings_diagnostics_include_policy_and_quality_files_once() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path().canonicalize().unwrap();
    let policy = dir.join("custom-policy.sqlite");
    let quality = dir.join("custom-quality.sqlite");
    let mut state = query_state();
    state.policy_service = std::sync::Arc::new(crate::PolicyService::open(&policy).unwrap());
    state.quality = crate::quality::QualityService::open(&quality);
    let router = internal_router(state);
    let size = |path: &std::path::Path| {
        ["", "-wal", "-shm"]
            .iter()
            .map(|suffix| {
                std::fs::metadata(format!("{}{suffix}", path.display())).map_or(0, |m| m.len())
            })
            .sum::<u64>()
    };
    // Exercise both fresh scans and cached summaries.
    for _ in 0..2 {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/internal/settings/diagnostics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json = parse_json(response).await;
        let usage = &json["data"]["storage_usage"];
        assert!(size(&policy) > 0 && size(&quality) > 0);
        assert_eq!(usage["policy_bytes"], size(&policy));
        assert_eq!(usage["quality_bytes"], size(&quality));
        let total = usage["control_plane_bytes"].as_u64().unwrap() + size(&policy) + size(&quality);
        assert_eq!(usage["sqlite_bytes"], total);
        assert_eq!(
            usage["total_bytes"],
            total
                + usage["parquet_bytes"].as_u64().unwrap()
                + usage["journal_bytes"].as_u64().unwrap()
        );
    }
}

#[tokio::test]
async fn settings_diagnostics_endpoint() {
    let state = query_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["db_backend"], "local");
    assert!(json["data"]["db_size_bytes"].as_i64().unwrap() > 0);
    let usage = &json["data"]["storage_usage"];
    let sqlite_bytes = usage["sqlite_bytes"].as_u64().unwrap();
    let parquet_bytes = usage["parquet_bytes"].as_u64().unwrap();
    let traffic_archive_bytes = usage["traffic_archive_bytes"].as_u64().unwrap();
    let session_archive_bytes = usage["session_archive_bytes"].as_u64().unwrap();
    let contrib_archive_bytes = usage["contrib_archive_bytes"].as_u64().unwrap();
    let journal_bytes = usage["journal_bytes"].as_u64().unwrap();
    let total_bytes = usage["total_bytes"].as_u64().unwrap();
    assert!(sqlite_bytes > 0);
    assert_eq!(
        parquet_bytes,
        traffic_archive_bytes + session_archive_bytes + contrib_archive_bytes
    );
    assert_eq!(total_bytes, sqlite_bytes + parquet_bytes + journal_bytes);
    assert!(json["data"]["sqlite"]["page_size_bytes"].as_i64().unwrap() > 0);
    assert!(json["data"]["sqlite"]["freelist_pages"].as_i64().unwrap() >= 0);
    assert!(json["data"]["sqlite"]["wal_file_bytes"].is_null());
    assert!(json["data"]["gateway"].is_object());
    assert!(json["data"]["retention"].is_object());
    assert_eq!(json["data"]["collector_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["data"]["classification"]["availability"], "ready");
    assert_eq!(json["data"]["classification"]["classifier_version"], "test");
    assert_eq!(
        json["data"]["classification"]["stats"]["application_count"],
        3
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["selfhost_application_count"],
        1
    );
    assert_eq!(json["data"]["classification"]["stats"]["client_count"], 1);
    assert_eq!(json["data"]["classification"]["stats"]["protocol_count"], 2);
    assert_eq!(
        json["data"]["classification"]["stats"]["sample_match_requests"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["signature_match_count"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["signature_match_application_count"],
        0
    );
    assert_eq!(
        json["data"]["classification"]["stats"]["rule_version"],
        "test-rule-version"
    );
    assert!(
        json["data"]["classification"]["stats"]["updated_at_unix_ms"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(json["data"].get("rule_sources").is_none());
}

#[tokio::test]
async fn sqlite_diagnostics_reports_database_and_wal_file_sizes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("diagnostics.db");
    let storage = SqliteStorage::open_control_plane(&db).unwrap();
    storage
        .connection()
        .execute("CREATE TABLE diagnostic_probe (value INTEGER)", [])
        .unwrap();
    let wal = dir.path().join("diagnostics.db-wal");
    let wal_before = std::fs::metadata(&wal).unwrap().len();
    assert!(wal_before > 0);
    let state =
        CollectorState::with_storage(ENROLLMENT_TOKEN, storage, repository_rule_engine()).unwrap();
    let response = internal_router(state)
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(
        json["data"]["sqlite"]["wal_file_bytes"].as_u64(),
        Some(wal_before)
    );
    assert!(
        json["data"]["sqlite"]["database_file_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
}

#[tokio::test]
async fn settings_diagnostics_includes_classifier_manager_field() {
    let state = test_state();
    let router = internal_router(state);
    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/diagnostics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert!(json["data"].get("classifier_manager").is_some());
}

#[test]
fn classifier_manager_status_parsing() {
    let temp = tempfile::tempdir().unwrap();
    let status_file = temp.path().join("status.json");
    let status_json = serde_json::json!({
        "state": "running",
        "current_version": "0.1.0",
        "candidate_version": null,
        "last_checked_at": 1726000000,
        "last_error": null
    });
    std::fs::write(&status_file, serde_json::to_vec(&status_json).unwrap()).unwrap();

    let parsed = crate::query_api::classifier_manager_status_from_path(&status_file);
    assert!(parsed.is_some());
    let val = parsed.unwrap();
    assert_eq!(val["state"], "running");
    assert_eq!(val["current_version"], "0.1.0");
    assert_eq!(val["last_checked_at"], 1726000000);

    let nonexistent = temp.path().join("nonexistent.json");
    assert!(crate::query_api::classifier_manager_status_from_path(&nonexistent).is_none());
}

#[tokio::test]
async fn settings_geo_endpoints() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .oneshot(
            Request::builder()
                .uri("/internal/settings/geo")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert!(json["data"]["directory"].is_string());
    assert!(
        json["data"]["attribution"]
            .as_str()
            .unwrap()
            .contains("GeoLite2")
    );
    assert!(json["data"]["databases"].is_array());
    let databases = json["data"]["databases"].as_array().unwrap();
    assert!(
        databases
            .iter()
            .any(|d| d["filename"] == "GeoLite2-City.mmdb")
    );
    assert!(
        databases
            .iter()
            .any(|d| d["filename"] == "GeoLite2-ASN.mmdb")
    );
}

fn invalid_geo_update_sources() -> serde_json::Value {
    serde_json::json!({
        "city_url": "ftp://example.invalid/invalid-city.mmdb",
        "asn_url": "ftp://example.invalid/invalid-asn.mmdb",
    })
}

async fn post_geo_update_for_test(
    state: CollectorState,
    body: serde_json::Value,
) -> axum::response::Response {
    internal_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/geo/update")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn settings_geo_update_endpoint_handles_error() {
    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let directory = tempdir().unwrap();
    let state = test_state();
    state.lock().geo_directory = directory.path().to_path_buf();
    let original_provider = Arc::clone(&state.lock().geo_provider);
    let response = post_geo_update_for_test(state.clone(), invalid_geo_update_sources()).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "geo_update_error");
    assert!(json["error"].get("updated").is_none());
    assert!(json["error"].get("failed").is_none());
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
    assert!(Arc::ptr_eq(&original_provider, &state.lock().geo_provider));
}

#[tokio::test]
async fn settings_geo_update_endpoint_returns_conflict_while_update_is_running() {
    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let (entered, locked) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let running_update = tokio::task::spawn_blocking(move || {
        let _guard = geo_updater::GeoUpdateGuard::try_acquire().unwrap();
        entered.send(()).unwrap();
        let _ = wait.recv();
    });
    locked.await.unwrap();

    let response = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        post_geo_update_for_test(test_state(), invalid_geo_update_sources()),
    )
    .await;
    drop(release);
    running_update.await.unwrap();

    let response = response.expect("concurrent request must finish while the lock is held");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let json = parse_json(response).await;
    assert_eq!(
        json["error"],
        serde_json::json!({
            "code": "geo_update_in_progress",
            "message": "Geo database update already in progress",
        })
    );
}

#[tokio::test]
async fn settings_geo_update_endpoint_reloads_city_when_asn_fails() {
    use geo_updater::{ASN_FILENAME, CITY_FILENAME, tests::build_minimal_valid_mmdb};

    let _test_guard = geo_updater::tests::GEO_UPDATE_TEST_LOCK.lock().await;
    let directory = tempdir().unwrap();
    let city_path = directory.path().join(CITY_FILENAME);
    std::fs::write(&city_path, build_minimal_valid_mmdb("Seattle")).unwrap();
    let state = test_state();
    let original: Arc<dyn GeoProvider> =
        Arc::new(netqmon_geo::LocalDbProvider::load(directory.path()).provider);
    {
        let mut inner = state.lock();
        inner.geo_directory = directory.path().to_path_buf();
        inner.geo_provider = Arc::clone(&original);
        *state.query_geo.write().unwrap() = Arc::clone(&original);
    }
    let lookup_city = |provider: &dyn GeoProvider| {
        provider
            .lookup("8.8.8.8".parse().unwrap())
            .unwrap()
            .unwrap()
            .city
            .unwrap()
    };
    assert_eq!(lookup_city(original.as_ref()), "Seattle");

    let new_city = build_minimal_valid_mmdb("New York");
    let served_city = new_city.clone();
    let fixture = Router::new()
        .route("/city.mmdb", get(move || async move { served_city }))
        .route("/asn.mmdb", get(|| async { StatusCode::NOT_FOUND }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, fixture).await.unwrap() });
    let response = post_geo_update_for_test(
        state.clone(),
        serde_json::json!({
            "city_url": format!("http://{address}/city.mmdb"),
            "asn_url": format!("http://{address}/asn.mmdb"),
        }),
    )
    .await;
    server.abort();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json = parse_json(response).await;
    assert_eq!(json["error"]["code"], "geo_update_error");
    assert_eq!(json["error"]["updated"], serde_json::json!([CITY_FILENAME]));
    assert_eq!(json["error"]["failed"], ASN_FILENAME);
    assert!(json["error"]["message"].as_str().unwrap().contains("404"));
    assert_eq!(std::fs::read(&city_path).unwrap(), new_city);
    assert!(!directory.path().join(ASN_FILENAME).exists());
    assert_eq!(lookup_city(original.as_ref()), "Seattle");
    assert_eq!(lookup_city(state.lock().geo_provider.as_ref()), "New York");
    assert_eq!(
        lookup_city(state.query_geo.read().unwrap().as_ref()),
        "New York"
    );
}

#[tokio::test]
async fn settings_license_endpoints() {
    let state = test_state();
    let router = internal_router(state);

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/settings/license")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = parse_json(response).await;
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["data"]["activated"], false);
    assert_eq!(json["data"]["edition"], "community");

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/license/activate")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "license_key": "   " }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/settings/license/check")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn sample_endpoint_enforces_auth_gateway_and_limits() {
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};
    let state = test_state();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-test".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let mut batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: 1000,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 17,
                client_ip: vec![192, 0, 2, 1],
                client_port: 50000,
                remote_ip: vec![198, 51, 100, 1],
                remote_port: 443,
                first_seen_unix_ms: 1000,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: 1000,
                original_length: 64,
                captured_length: 64,
                payload: vec![0x45; 64],
            }],
            total_captured_bytes: 64,
        }],
    };
    let request = |batch: &FlowSampleBatch, token: &str| {
        Request::builder()
            .method("POST")
            .uri("/v1/ingest/samples")
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(batch.encode_to_vec()))
            .unwrap()
    };
    let router = public_router(state.clone());
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, "wrong-token"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    batch.gateway_id = "other".into();
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    batch.gateway_id = enrolled.gateway_id;
    batch.samples[0].total_captured_bytes = 1;
    assert_eq!(
        router
            .clone()
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    batch.samples[0].total_captured_bytes = 64;
    assert_eq!(
        router
            .oneshot(request(&batch, &enrolled.agent_token))
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(state.lock().accepted_batches, 0);
}

#[cfg(ndpi_available)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_sample_ingestion_updates_ended_flow_without_persisting_payload() {
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};
    let mut state = test_state_with_repository_rules();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-test".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let inner = Arc::downgrade(&state.inner);
    let signature_matcher = Arc::new(classifier::ClassifierdSignatureMatcher::new(
        state.lock().classifier.clone(),
    ));
    state.sampling = Arc::new(dpi::SamplingService::new(
        true,
        dpi::default_engine(),
        signature_matcher,
        move |result| {
            if let Some(inner) = inner.upgrade() {
                apply_sample_result(&mut inner.lock().unwrap(), &result).unwrap();
            }
        },
    ));
    let timestamp = 1_700_000_000_000;
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        direction: 1,
        first_seen_unix_ms: timestamp,
        last_seen_unix_ms: timestamp,
        upload_bytes: 108,
        packets: 1,
        lifecycle: FlowLifecycle::Ended.into(),
        protocol_hint: "bittorrent_handshake".into(),
        ..Default::default()
    };
    let telemetry = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&telemetry).unwrap();
    let read = || {
        let (attr, bytes) = recorded_attribution(&state, 50000);
        (attr.protocol_id, bytes, attr.evidence_json)
    };
    assert_eq!(read().0, "unknown", "legacy Agent hint must be ignored");
    let mut payload = vec![0; 108];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&108u16.to_be_bytes());
    payload[8] = 64;
    payload[9] = 6;
    payload[12..16].copy_from_slice(&flow.client_ip);
    payload[16..20].copy_from_slice(&flow.remote_ip);
    payload[20..22].copy_from_slice(&50000u16.to_be_bytes());
    payload[22..24].copy_from_slice(&443u16.to_be_bytes());
    payload[32] = 0x50;
    payload[33] = 0x18;
    payload[40] = 19;
    payload[41..60].copy_from_slice(b"BitTorrent protocol");
    let batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id,
        boot_id: "sample-test".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 6,
                client_ip: flow.client_ip.clone(),
                client_port: flow.client_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                first_seen_unix_ms: timestamp,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: timestamp,
                original_length: 108,
                captured_length: 108,
                payload,
            }],
            total_captured_bytes: 108,
        }],
    };
    let encoded = netqmon_protocol::encode_flow_sample_batch(&batch, 0).unwrap();
    let response = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/samples")
                .header(AUTHORIZATION, format!("Bearer {}", enrolled.agent_token))
                .header(CONTENT_ENCODING, "zstd")
                .body(Body::from(encoded.body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    for _ in 0..100 {
        if read().0 == "bittorrent" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (protocol, bytes, evidence) = read();
    assert_eq!(protocol, "bittorrent");
    assert_eq!(bytes, 108);
    assert!(evidence.contains("ndpi"));
    assert!(!evidence.contains("BitTorrent protocol"));
    let diagnostics = state.sampling.diagnostics().to_string();
    assert!(!diagnostics.contains("payload"));
    assert!(!diagnostics.contains("BitTorrent protocol"));
    assert_eq!(state.lock().accepted_batches, 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn signature_sample_match_reclassifies_flow_without_dpi() {
    use crate::dpi::engine::{DpiEngine, DpiFlow, DpiResult};
    use netqmon_protocol::v1::{FlowSample, FlowSampleBatch, FlowSampleKey, SamplePacket};

    struct NoDpiEngine;
    struct NoDpiFlow;
    impl DpiEngine for NoDpiEngine {
        fn name(&self) -> &'static str {
            "fixture"
        }
        fn start(&self, _: &FlowSampleKey) -> Result<Box<dyn DpiFlow>, String> {
            Ok(Box::new(NoDpiFlow))
        }
    }
    impl DpiFlow for NoDpiFlow {
        fn classify(&mut self, _: &[SamplePacket]) -> Option<DpiResult> {
            None
        }
        fn finish(&mut self) -> Option<DpiResult> {
            None
        }
    }

    let mut state = test_state_with_repository_rules();
    let enrolled = state
        .enroll(&EnrollRequest {
            boot_id: "sample-signature".into(),
            agent_version: "test".into(),
            protocol_version: 1,
            gateway_name: "test".into(),
            enrollment_token: ENROLLMENT_TOKEN.into(),
        })
        .unwrap();
    let inner = Arc::downgrade(&state.inner);
    let signature_matcher = Arc::new(classifier::ClassifierdSignatureMatcher::new(
        state.lock().classifier.clone(),
    ));
    state.sampling = Arc::new(dpi::SamplingService::new(
        true,
        Arc::new(NoDpiEngine),
        signature_matcher,
        move |result| {
            if let Some(inner) = inner.upgrade() {
                apply_sample_result(&mut inner.lock().unwrap(), &result).unwrap();
            }
        },
    ));
    let timestamp = 1_700_000_000_000;
    let flow = FlowDelta {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        direction: 1,
        first_seen_unix_ms: timestamp,
        last_seen_unix_ms: timestamp,
        upload_bytes: 108,
        packets: 1,
        lifecycle: FlowLifecycle::Ended.into(),
        ..Default::default()
    };
    let telemetry = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&telemetry).unwrap();
    let read = || {
        let (attr, _) = recorded_attribution(&state, u16::try_from(flow.client_port).unwrap());
        (
            attr.application_id,
            attr.organization_id,
            attr.evidence_json,
        )
    };
    assert_eq!(read().0, "unknown");

    let mut payload = vec![0u8; 48];
    payload[0] = 0x45;
    payload[2..4].copy_from_slice(&48u16.to_be_bytes());
    payload[8] = 64;
    payload[9] = 6;
    payload[12..16].copy_from_slice(&flow.client_ip);
    payload[16..20].copy_from_slice(&flow.remote_ip);
    payload[20..22].copy_from_slice(&50000u16.to_be_bytes());
    payload[22..24].copy_from_slice(&443u16.to_be_bytes());
    payload[32] = 0x50;
    payload[33] = 0x10;
    payload[40..44].copy_from_slice(&[0x33, 0x66, 0x00, 0x0b]);
    payload[44] = 0x0c;
    let batch = FlowSampleBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 1,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        samples: vec![FlowSample {
            flow_id: "flow".into(),
            policy_flow_id: String::new(),
            key: Some(FlowSampleKey {
                ip_version: 4,
                protocol: 6,
                client_ip: flow.client_ip.clone(),
                client_port: flow.client_port,
                remote_ip: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
                first_seen_unix_ms: timestamp,
            }),
            packets: vec![SamplePacket {
                direction: 1,
                timestamp_unix_ms: timestamp,
                original_length: u32::try_from(payload.len()).unwrap(),
                captured_length: u32::try_from(payload.len()).unwrap(),
                payload,
            }],
            total_captured_bytes: 48,
        }],
    };
    let encoded = netqmon_protocol::encode_flow_sample_batch(&batch, 0).unwrap();
    let response = public_router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ingest/samples")
                .header(AUTHORIZATION, format!("Bearer {}", enrolled.agent_token))
                .header(CONTENT_ENCODING, "zstd")
                .body(Body::from(encoded.body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    for _ in 0..200 {
        let (_, _, evidence) = read();
        if evidence.contains("payload_signature") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (_, _, evidence) = read();
    assert!(
        evidence.contains("payload_signature"),
        "the ended flow records the signature evidence: {evidence}"
    );
    assert!(
        !evidence.contains("3366000b"),
        "raw payload bytes must never be persisted"
    );

    let followup = TelemetryBatch {
        gateway_id: enrolled.gateway_id.clone(),
        boot_id: "sample-signature".into(),
        sequence: 2,
        sent_at: timestamp,
        agent_version: "test".into(),
        protocol_version: 1,
        flows: vec![flow.clone()],
        ..Default::default()
    };
    state.accept_batch(&followup).unwrap();
    let (attr, _) = recorded_attribution(&state, u16::try_from(flow.client_port).unwrap());
    let (application, organization, category, evidence) = (
        attr.application_id,
        attr.organization_id,
        attr.category_id,
        attr.evidence_json,
    );
    assert_eq!(application, "honor_of_kings");
    assert_eq!(organization, "tencent");
    assert_eq!(category, "gaming");
    assert!(evidence.contains("payload_signature"));
    assert_eq!(state.lock().accepted_batches, 2);
}

#[test]
fn missing_classifierd_never_blocks_signature_matching_or_sampling() {
    use crate::dpi::SignatureMatcher;
    use netqmon_protocol::v1::FlowSampleKey;

    let handle =
        classifier::ClassifierHandle::connect(PathBuf::from("/missing/netqmon-classifierd.sock"))
            .unwrap();
    let matcher = classifier::ClassifierdSignatureMatcher::new(handle);
    let key = FlowSampleKey {
        ip_version: 4,
        protocol: 6,
        client_ip: vec![192, 0, 2, 1],
        client_port: 50000,
        remote_ip: vec![198, 51, 100, 2],
        remote_port: 443,
        first_seen_unix_ms: 1,
    };
    let packets = vec![netqmon_protocol::v1::SamplePacket {
        direction: 1,
        timestamp_unix_ms: 1,
        original_length: 48,
        captured_length: 48,
        payload: vec![0x45; 48],
    }];
    let started = std::time::Instant::now();
    let observed = matcher.match_sample(&key, &packets);
    assert!(observed.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a missing classifierd must fail fast, not stall the DPI worker"
    );
}

#[test]
fn hostname_domain_rules_fill_unknown_dns_without_overriding_dns_applications() {
    let state = test_state_with_repository_rules();
    let inner = state.lock();
    for (dns, hostname, native, expected, expected_domain) in [
        (
            "cdn.unmatched.test",
            "www.youtube.com",
            "Netflix",
            "youtube",
            "www.youtube.com",
        ),
        (
            "netflix.com",
            "www.youtube.com",
            "YouTube",
            "netflix",
            "netflix.com",
        ),
        (
            "cdn.unmatched.test",
            "",
            "YouTube",
            "youtube",
            "cdn.unmatched.test",
        ),
    ] {
        let batch = TelemetryBatch {
            sent_at: 1000,
            flows: vec![FlowDelta {
                client_ip: vec![192, 0, 2, 1],
                remote_ip: vec![198, 51, 100, 1],
                protocol: 6,
                remote_port: 443,
                last_seen_unix_ms: 1000,
                ..Default::default()
            }],
            dns_observations: vec![DnsObservation {
                client_ip: vec![192, 0, 2, 1],
                answer_ip: vec![198, 51, 100, 1],
                domain: dns.into(),
                observed_at_unix_ms: 1000,
                ttl_seconds: 60,
                ..Default::default()
            }],
            ..Default::default()
        };
        let dpi = dpi::engine::DpiResult {
            protocol: "tls".into(),
            source: "ndpi".into(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([
                ("hostname".into(), hostname.into()),
                ("application_protocol".into(), native.into()),
            ]),
        };
        let result = classify_batch(
            &inner.storage,
            &inner.classifier,
            inner.geo_provider.as_ref(),
            &mut ServiceBindingCache::default(),
            &DnsDomainCache::default(),
            &mut FaviconEndpointCache::default(),
            &batch,
            &[Some(dpi::SampleAnalysis {
                dpi: Some(dpi),
                signatures: Vec::new(),
            })],
            false,
        )
        .unwrap();
        assert_eq!(result[0].application_id, expected);
        assert_eq!(result[0].domain.as_deref(), Some(expected_domain));
        assert_eq!(result[0].category_id, "streaming");
        assert_eq!(result[0].protocol_id, "tls");
    }
}

#[test]
fn local_hostname_does_not_identify_selfhost_or_bind_reverse_proxy_port() {
    let state = test_state_with_repository_rules();
    let inner = state.lock();
    let batch = TelemetryBatch {
        sent_at: 1_000,
        flows: vec![FlowDelta {
            client_ip: vec![192, 168, 2, 10],
            remote_ip: vec![192, 168, 2, 20],
            protocol: 6,
            remote_port: 443,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let dpi = dpi::engine::DpiResult {
        protocol: "tls".into(),
        source: "ndpi".into(),
        confidence: 1.0,
        metadata: std::collections::BTreeMap::from([(
            "hostname".into(),
            "jellyfin.home.arpa".into(),
        )]),
    };
    let mut bindings = ServiceBindingCache::default();
    let identified = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut bindings,
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &[Some(dpi::SampleAnalysis {
            dpi: Some(dpi),
            signatures: Vec::new(),
        })],
        false,
    )
    .unwrap();
    assert_eq!(identified[0].application_id, "unknown");

    let without_hostname = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut bindings,
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &[None],
        false,
    )
    .unwrap();
    assert_eq!(without_hostname[0].application_id, "unknown");
    assert!(!attribution_has_evidence(
        &without_hostname[0],
        "service_binding"
    ));
}

#[test]
fn same_batch_dns_links_dual_stack_addresses_without_cross_device_leakage() {
    let mac = vec![2, 0, 0, 0, 0, 1];
    let ipv4 = vec![192, 0, 2, 1];
    let ipv6 = vec![0x20; 16];
    let mut batch = TelemetryBatch {
        device_observations: vec![
            netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: ipv4.clone(),
                last_seen_unix_ms: 1_000,
                ..Default::default()
            },
            netqmon_protocol::v1::DeviceObservation {
                mac: mac.clone(),
                ip: ipv6.clone(),
                last_seen_unix_ms: 1_000,
                ..Default::default()
            },
        ],
        dns_observations: vec![DnsObservation {
            client_ip: ipv6,
            answer_ip: vec![198, 51, 100, 1],
            domain: "video.example.test".into(),
            ttl_seconds: 60,
            observed_at_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 1_001),
        Some("video.example.test")
    );
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 61_000),
        None
    );
    assert_eq!(
        resolve_batch_domain(&batch, &[192, 0, 2, 2], &[198, 51, 100, 1], 1_001),
        None
    );
    batch
        .device_observations
        .push(netqmon_protocol::v1::DeviceObservation {
            mac: vec![2, 0, 0, 0, 0, 2],
            ip: ipv4.clone(),
            last_seen_unix_ms: 1_000,
            ..Default::default()
        });
    assert_eq!(
        resolve_batch_domain(&batch, &ipv4, &[198, 51, 100, 1], 1_001),
        None
    );
}

#[allow(clippy::too_many_lines)]
fn spawn_batch_mock_classifier_server(
    socket_path: &Path,
    error_entry_id: Option<&'static str>,
) -> std::thread::JoinHandle<Vec<Vec<netqmon_classifier_client::ClassificationRequest>>> {
    let listener = std::os::unix::net::UnixListener::bind(socket_path).unwrap();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};

        let mut observed_batches = Vec::new();
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let request: netqmon_classifier_client::ClientRequest =
                    serde_json::from_str(&line).unwrap();
                let response = match request {
                    netqmon_classifier_client::ClientRequest::Handshake {
                        request_id,
                        handshake,
                    } => netqmon_classifier_client::ServerResponse::Handshake {
                        request_id,
                        handshake: netqmon_classifier_client::Handshake {
                            min_protocol_version: 2,
                            max_protocol_version: 2,
                            capabilities: handshake.capabilities,
                            max_frame_bytes: 4 * 1024 * 1024,
                        },
                        accepted: true,
                        error: None,
                    },
                    netqmon_classifier_client::ClientRequest::Health { request_id } => {
                        netqmon_classifier_client::ServerResponse::Health {
                            request_id,
                            health: netqmon_classifier_client::ClassifierHealth {
                                ready: true,
                                detail: None,
                            },
                        }
                    }
                    netqmon_classifier_client::ClientRequest::ClassifyBatch {
                        request_id,
                        request,
                    } => {
                        observed_batches.push(request.entries.clone());
                        let entries = request
                            .entries
                            .into_iter()
                            .map(|entry| {
                                if error_entry_id == Some(entry.entry_id.as_str()) {
                                    return netqmon_classifier_client::ClassificationResult {
                                        entry_id: entry.entry_id,
                                        organization: None,
                                        application: None,
                                        traffic_class: None,
                                        traffic_role: None,
                                        protocol: None,
                                        evidence: Vec::new(),
                                        device_evidence: Vec::new(),
                                        error: Some(
                                            netqmon_classifier_client::ClassificationError {
                                                code: "entry_error".to_owned(),
                                                message: "simulated single-entry error".to_owned(),
                                            },
                                        ),
                                    };
                                }
                                let domain = entry
                                    .domain
                                    .as_deref()
                                    .unwrap_or_default()
                                    .to_ascii_lowercase();
                                let dpi_app = if entry.domain_only {
                                    None
                                } else {
                                    entry
                                        .dpi_evidence
                                        .as_ref()
                                        .and_then(|dpi| dpi.attributes.get("application_protocol"))
                                        .map(|v| v.to_ascii_lowercase())
                                };
                                let dpi_proto = if entry.domain_only {
                                    None
                                } else {
                                    entry
                                        .dpi_evidence
                                        .as_ref()
                                        .and_then(|dpi| dpi.attributes.get("protocol"))
                                        .cloned()
                                };
                                let (org, app, class) = if domain.contains("youtube.com") {
                                    (Some("google"), Some("youtube"), Some("streaming"))
                                } else if domain.contains("netflix.com") {
                                    (Some("netflix"), Some("netflix"), Some("streaming"))
                                } else if dpi_app.as_deref() == Some("youtube") {
                                    (Some("google"), Some("youtube"), Some("streaming"))
                                } else if dpi_app.as_deref() == Some("netflix") {
                                    (Some("netflix"), Some("netflix"), Some("streaming"))
                                } else {
                                    (None, None, None)
                                };
                                netqmon_classifier_client::ClassificationResult {
                                    entry_id: entry.entry_id,
                                    organization: org.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    application: app.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    traffic_class: class.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id: id.to_owned(),
                                            confidence: 1.0,
                                        }
                                    }),
                                    traffic_role: None,
                                    protocol: dpi_proto.map(|id| {
                                        netqmon_classifier_client::ClassifiedEntity {
                                            id,
                                            confidence: 1.0,
                                        }
                                    }),
                                    evidence: app
                                        .map(|id| {
                                            vec![
                                                netqmon_classifier_client::ClassificationEvidence {
                                                    evidence_type: "domain_suffix".to_owned(),
                                                    value: id.to_owned(),
                                                    source: "mock".to_owned(),
                                                    weight: 1.0,
                                                },
                                            ]
                                        })
                                        .unwrap_or_default(),
                                    device_evidence: Vec::new(),
                                    error: None,
                                }
                            })
                            .collect();
                        netqmon_classifier_client::ServerResponse::ClassificationBatch {
                            request_id,
                            result: netqmon_classifier_client::ClassificationBatchResult {
                                entries,
                                rule_context: None,
                            },
                        }
                    }
                    other => panic!("unexpected classifier request: {other:?}"),
                };
                writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
                writer.flush().unwrap();
            }
        }
        observed_batches
    })
}

#[test]
fn resolved_batch_uses_at_most_two_ipc_rounds() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("r2.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, None);
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let flows = (0..8)
        .map(|i| FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 40_000 + i,
            remote_ip: vec![198, 51, 100, u8::try_from(i + 1).unwrap()],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gw-two-round".to_owned(),
        sent_at: 1_000,
        flows,
        ..Default::default()
    };
    let domains = vec![Some("cdn.unmatched.test".to_owned()); 8];
    let recent_dns = vec![None; 8];
    let mut analyses = vec![None; 8];
    for idx in [2_usize, 5_usize] {
        analyses[idx] = Some(dpi::SampleAnalysis {
            dpi: Some(dpi::engine::DpiResult {
                protocol: "tls".to_owned(),
                source: "ndpi".to_owned(),
                confidence: 1.0,
                metadata: std::collections::BTreeMap::from([
                    ("hostname".to_owned(), "www.youtube.com".to_owned()),
                    ("application_protocol".to_owned(), "Netflix".to_owned()),
                ]),
            }),
            signatures: Vec::new(),
        });
    }

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 2);
    assert_eq!(attributions.len(), 8);
    for (idx, attribution) in attributions.iter().enumerate() {
        if idx == 2 || idx == 5 {
            assert_eq!(attribution.application_id, "youtube");
            assert_eq!(attribution.domain.as_deref(), Some("www.youtube.com"));
        } else {
            assert_eq!(attribution.application_id, "unknown");
            assert_eq!(attribution.domain.as_deref(), Some("cdn.unmatched.test"));
        }
    }

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 2);
    assert_eq!(observed_batches[0].len(), 8);
    assert_eq!(observed_batches[1].len(), 6);
    assert_eq!(observed_batches[1][0].entry_id, "2:dns");
    assert!(observed_batches[1][0].domain_only);
    assert_eq!(observed_batches[1][1].entry_id, "2:host_id");
    assert!(observed_batches[1][1].domain_only);
    assert_eq!(observed_batches[1][2].entry_id, "2:host");
    assert!(!observed_batches[1][2].domain_only);
    assert_eq!(observed_batches[1][3].entry_id, "5:dns");
    assert_eq!(observed_batches[1][4].entry_id, "5:host_id");
    assert_eq!(observed_batches[1][5].entry_id, "5:host");
}

#[test]
fn resolved_batch_skips_hostname_override_when_dns_identity_has_application() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("dns.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, None);
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let batch = TelemetryBatch {
        gateway_id: "gw-dns-wins".to_owned(),
        sent_at: 1_000,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 41_000,
            remote_ip: vec![198, 51, 100, 10],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        }],
        ..Default::default()
    };
    let domains = vec![Some("netflix.com".to_owned())];
    let recent_dns = vec![None];
    let analyses = vec![Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([
                ("hostname".to_owned(), "www.youtube.com".to_owned()),
                ("application_protocol".to_owned(), "YouTube".to_owned()),
            ]),
        }),
        signatures: Vec::new(),
    })];

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 2);
    assert_eq!(attributions[0].application_id, "netflix");
    assert_eq!(attributions[0].domain.as_deref(), Some("netflix.com"));

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 2);
}

#[test]
fn resolved_batch_fails_open_per_flow_on_single_entry_error() {
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("err.sock");
    let server = spawn_batch_mock_classifier_server(&socket_path, Some("2"));
    let classifier = crate::classifier::ClassifierHandle::connect(socket_path).unwrap();

    let flows = (0..4)
        .map(|i| FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port: 42_000 + i,
            remote_ip: vec![198, 51, 100, u8::try_from(i + 1).unwrap()],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 1_000,
            ..Default::default()
        })
        .collect();
    let batch = TelemetryBatch {
        gateway_id: "gw-entry-error".to_owned(),
        sent_at: 1_000,
        flows,
        ..Default::default()
    };
    let domains = vec![
        Some("www.youtube.com".to_owned()),
        Some("netflix.com".to_owned()),
        Some("www.youtube.com".to_owned()),
        Some("netflix.com".to_owned()),
    ];
    let recent_dns = vec![None; 4];
    let mut analyses = vec![None; 4];
    analyses[2] = Some(dpi::SampleAnalysis {
        dpi: Some(dpi::engine::DpiResult {
            protocol: "tls".to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: std::collections::BTreeMap::from([(
                "hostname".to_owned(),
                "netflix.com".to_owned(),
            )]),
        }),
        signatures: Vec::new(),
    });

    let attributions = classify_resolved_batch(
        &classifier,
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        &batch,
        &analyses,
        false,
        &domains,
        &recent_dns,
        None,
    )
    .unwrap();

    assert_eq!(classifier.classify_batch_call_count(), 1);
    assert_eq!(attributions[0].application_id, "youtube");
    assert_eq!(attributions[1].application_id, "netflix");
    assert_eq!(attributions[2].application_id, "unknown");
    assert_eq!(attributions[2].domain.as_deref(), Some("www.youtube.com"));
    assert_eq!(attributions[3].application_id, "netflix");

    drop(classifier);
    let observed_batches = server.join().unwrap();
    assert_eq!(observed_batches.len(), 1);
}
