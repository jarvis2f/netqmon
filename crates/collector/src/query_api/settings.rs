use super::*;

pub(crate) async fn get_retention(State(state): State<CollectorState>) -> Response {
    let inner = state.query();
    let result = inner.storage.load_retention_policy();
    match result {
        Ok(policy) => api_ok(json!({
            "flow_sessions_days": policy.flow_sessions_days,
            "dns_days": policy.dns_days,
            "minute_days": policy.minute_days,
            "hour_days": policy.hour_days,
            "day_days": policy.day_days,
        })),
        Err(error) => storage_error(error),
    }
}

#[derive(Deserialize)]
#[allow(clippy::struct_field_names)]
pub(crate) struct RetentionUpdate {
    pub(crate) flow_sessions_days: u32,
    pub(crate) dns_days: u32,
    pub(crate) minute_days: u32,
    pub(crate) hour_days: u32,
    pub(crate) day_days: u32,
}

pub(crate) enum PutRetentionOutcome {
    Ok,
    StorageError(crate::StorageError),
    ApplyFailed { post_commit: bool },
}

pub(crate) fn apply_retention_update_blocking(
    state: &CollectorState,
    retention_guard: tokio::sync::OwnedMutexGuard<()>,
    policy: &netqmon_storage::RetentionPolicy,
    now: u64,
) -> PutRetentionOutcome {
    let previous_policy = {
        let mut inner = state.lock();
        let previous = match inner.storage.load_retention_policy() {
            Ok(previous) => previous,
            Err(error) => return PutRetentionOutcome::StorageError(error),
        };
        if let Err(error) = inner.storage.save_retention_policy(policy, now) {
            return PutRetentionOutcome::StorageError(error);
        }
        previous
    };
    if let Err(crate::TrafficRetentionFailure { error, post_commit }) =
        state.apply_traffic_retention(&retention_guard, now, policy)
    {
        if post_commit {
            tracing::error!(
                %error,
                "Traffic retention committed but trailing maintenance failed; preserving SQLite policy"
            );
            crate::schedule_retention_continuation(state.clone(), false);
            return PutRetentionOutcome::ApplyFailed { post_commit: true };
        }
        tracing::error!(%error, "failed to apply local flow session retention; rolling back SQLite");
        {
            let mut inner = state.lock();
            if let Err(rollback_error) = inner.storage.save_retention_policy(&previous_policy, now)
            {
                tracing::error!(
                    %rollback_error,
                    "failed to roll back SQLite retention policy after traffic retention failed"
                );
            }
        }
        return PutRetentionOutcome::ApplyFailed { post_commit: false };
    }
    PutRetentionOutcome::Ok
}

pub(crate) async fn put_retention(State(state): State<CollectorState>, body: Bytes) -> Response {
    let update: RetentionUpdate = match serde_json::from_slice(&body) {
        Ok(update) => update,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "request body must be valid JSON with flow_sessions_days, dns_days, minute_days, hour_days, day_days",
            );
        }
    };
    if update.minute_days == 0 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "minute_days must be at least 1",
        );
    }
    if update.hour_days != 0 && update.hour_days < update.minute_days {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "hour_days must be 0 (forever) or >= minute_days",
        );
    }
    if update.day_days != 0 && update.hour_days != 0 && update.day_days < update.hour_days {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_retention",
            "day_days must be 0 (forever) or >= hour_days",
        );
    }
    let policy = netqmon_storage::RetentionPolicy {
        flow_sessions_days: update.flow_sessions_days,
        dns_days: update.dns_days,
        minute_days: update.minute_days,
        hour_days: update.hour_days,
        day_days: update.day_days,
    };
    let retention_guard = state.retention_lock.clone().lock_owned().await;
    let now = now_ms();
    let task_state = state.clone();
    let task_policy = policy.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        apply_retention_update_blocking(&task_state, retention_guard, &task_policy, now)
    })
    .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            tracing::error!(%error, "retention worker task failed");
            PutRetentionOutcome::ApplyFailed { post_commit: false }
        }
    };
    match outcome {
        PutRetentionOutcome::Ok => api_ok(json!({
            "flow_sessions_days": policy.flow_sessions_days,
            "dns_days": policy.dns_days,
            "minute_days": policy.minute_days,
            "hour_days": policy.hour_days,
            "day_days": policy.day_days,
        })),
        PutRetentionOutcome::StorageError(error) => storage_error(error),
        PutRetentionOutcome::ApplyFailed { post_commit } => {
            let (code, message) = if post_commit {
                (
                    "retention_maintenance_pending",
                    "retention policy committed; trailing maintenance failed, retry",
                )
            } else {
                (
                    "retention_apply_failed",
                    "failed to apply flow session retention; retry",
                )
            };
            let mut response = api_error(StatusCode::SERVICE_UNAVAILABLE, code, message);
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            );
            response
        }
    }
}

pub(crate) async fn run_retention(State(state): State<CollectorState>) -> Response {
    let retention_guard = state.retention_lock.clone().lock_owned().await;
    let task_state = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _retention_guard = retention_guard;
        let now = now_ms();
        task_state.run_maintenance_locked(crate::MaintenanceKind::Retention, now)?;
        task_state.prune_expired_dns(now, crate::dns_prune_batch_rows())
    })
    .await;
    match result {
        Ok(Ok(crate::DnsPruneBatch { deleted, progress })) => {
            let complete = progress == crate::DnsPruneProgress::Complete;
            if !complete {
                crate::schedule_retention_continuation(state, true);
            }
            api_ok(json!({
                "status": if complete { "completed" } else { "in_progress" },
                "dns_deleted": deleted,
            }))
        }
        Ok(Err(error)) => storage_error(error),
        Err(error) => {
            tracing::error!(%error, "retention run task failed");
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "retention_run_failed",
                "retention maintenance task failed; retry",
            )
        }
    }
}

pub(crate) async fn reload_rules(State(state): State<CollectorState>) -> Response {
    let classifier = state.lock().classifier.clone();
    match classifier.reload_rules() {
        Ok(stats) => {
            let mut payload =
                serde_json::to_value(&stats).expect("rule statistics serialize as JSON object");
            payload["reloaded_at"] = json!(now_ms());
            api_ok(payload)
        }
        Err(error) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "classifier_unavailable",
            &error,
        ),
    }
}

// Keep diagnostics independent of the policy and quality writer locks. Only
// count files belonging to the opened databases, including custom paths.
#[derive(Clone, Copy)]
pub(crate) struct AuxiliaryFiles<'a> {
    policy: Option<&'a FsPath>,
    quality: Option<&'a FsPath>,
}

fn sqlite_file_bytes(path: &FsPath) -> Option<u64> {
    let mut bytes = std::fs::metadata(path).ok()?.len();
    for suffix in ["-wal", "-shm"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        match std::fs::metadata(name) {
            Ok(meta) => bytes = bytes.saturating_add(meta.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return None,
        }
    }
    Some(bytes)
}

impl AuxiliaryFiles<'_> {
    pub(crate) fn sizes(self, main: Option<&FsPath>) -> (Option<u64>, Option<u64>) {
        let policy = self
            .policy
            .filter(|p| Some(*p) != main)
            .and_then(sqlite_file_bytes);
        let quality = self
            .quality
            .filter(|p| Some(*p) != main && Some(*p) != self.policy)
            .and_then(sqlite_file_bytes);
        (policy, quality)
    }
}

pub(crate) async fn diagnostics(State(state): State<CollectorState>) -> Response {
    let files = AuxiliaryFiles {
        policy: state.policy_service.database_path.as_deref(),
        quality: state.quality.database_path.as_deref(),
    };
    let topology = state
        .realtime_snapshot()
        .gateway_health
        .as_ref()
        .and_then(|health| health.topology.clone());
    if let Some(traffic_queries) = &state.traffic_queries {
        let sampling = state.sampling.diagnostics();
        let plan = {
            let inner = state.query();
            match store::serve_or_error(traffic_queries, |queries| {
                queries.prepare_diagnostics(&inner, topology.clone(), sampling.clone(), files)
            }) {
                Ok(plan) => plan,
                Err(response) => return response,
            }
        };
        return match plan {
            store::DiagnosticsPlan::Ready(response) => response,
            store::DiagnosticsPlan::Scan {
                counts,
                budget,
                scan,
            } => {
                // Execute cold Parquet scanning off both the global StoreQueries
                // mutex and the Tokio async worker thread so ingestion and
                // status endpoints stay unblocked.
                let scan_outcome = tokio::task::spawn_blocking(move || {
                    let result = scan.execute(&budget);
                    (budget, result)
                })
                .await;
                let (budget, result) = match scan_outcome {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(%error, "diagnostics cold scan task failed");
                        return api_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "storage_error",
                            "diagnostics cold scan failed",
                        );
                    }
                };
                let (session_records, summary, unique_ms, recognition_ms) = match result {
                    Ok(values) => values,
                    Err(error) => return store::respond_query_error(error),
                };
                let inner = state.query();
                store::serve(traffic_queries, |queries| {
                    queries.finish_diagnostics(
                        &inner,
                        files,
                        topology,
                        sampling,
                        counts,
                        &budget,
                        session_records,
                        summary,
                        unique_ms,
                        recognition_ms,
                    )
                })
            }
        };
    }
    let inner = state.query();
    let result = (|| -> Result<Value, String> {
        let ch = inner
            .storage
            .clickhouse_storage()
            .ok_or_else(|| TRAFFIC_BACKEND_UNAVAILABLE.to_owned())?;
        let now = now_ms();
        let db_size = inner
            .storage
            .database_size_bytes()
            .map_err(|e| e.to_string())?;
        let active_flows = inner
            .storage
            .active_flow_count()
            .map_err(|e| e.to_string())?;
        let unknown_ratio = inner
            .storage
            .unknown_ratio(now.saturating_sub(DAY_MS))
            .map_err(|e| e.to_string())?;
        let retention = inner
            .storage
            .load_retention_policy()
            .map_err(|e| e.to_string())?;
        let gw_sql = "SELECT id, name, agent_version, kernel_version, openwrt_version, last_seen FROM gateways FINAL ORDER BY created_at LIMIT 1 FORMAT JSON";
        let res = ch.client().query_json(gw_sql).map_err(|e| e.to_string())?;
        let gateway = res["data"].as_array().and_then(|a| a.first()).map(|r| {
            json!({
                "id": r["id"].as_str().unwrap_or(""),
                "name": r["name"].as_str().unwrap_or(""),
                "agent_version": r["agent_version"].as_str().unwrap_or(""),
                "kernel_version": r["kernel_version"].as_str().unwrap_or(""),
                "openwrt_version": r["openwrt_version"].as_str().unwrap_or(""),
                "last_seen": r["last_seen"].as_i64().or_else(|| r["last_seen"].as_str().and_then(|s| s.parse().ok())).unwrap_or(0),
            })
        });

        let (policy, quality) = files.sizes(None);
        let sqlite = policy
            .unwrap_or_default()
            .saturating_add(quality.unwrap_or_default());
        Ok(json!({
            "collector_version": env!("CARGO_PKG_VERSION"),
            "db_backend": inner.storage.backend_name(),
            "db_size_bytes": db_size,
            "storage_usage": {
                "clickhouse_bytes": db_size,
                "sqlite_bytes": sqlite,
                "policy_bytes": policy,
                "quality_bytes": quality,
                "parquet_bytes": 0, "journal_bytes": 0,
                "traffic_archive_bytes": 0, "session_archive_bytes": 0, "contrib_archive_bytes": 0,
                "total_bytes": u64::try_from(db_size).unwrap_or_default().saturating_add(sqlite),
            },
            "sqlite": Value::Null,
            "gateway": gateway,
            "active_flows": active_flows,
            "unknown_ratio": unknown_ratio,
            "retention": {
                "flow_sessions_days": retention.flow_sessions_days,
                "dns_days": retention.dns_days,
                "minute_days": retention.minute_days,
                "hour_days": retention.hour_days,
                "day_days": retention.day_days,
            },
            "geo_enabled": inner.geo_provider.is_enabled(),
            "classification": inner.classifier.diagnostics(),
            "classifier_manager": classifier_manager_status(),
            "sampling": state.sampling.diagnostics(),
            "recognition": crate::recognition_diagnostics::diagnostics(&inner.storage, now.saturating_sub(DAY_MS))?,
            "topology": topology,
        }))
    })();
    result.map_or_else(storage_error, api_ok)
}

pub(crate) fn classifier_manager_status_from_path(path: &std::path::Path) -> Option<Value> {
    if !path.exists() {
        return None;
    }
    std::fs::read_to_string(path)
        .ok()
        .and_then(|content| serde_json::from_str::<Value>(&content).ok())
}

pub(crate) fn classifier_manager_status() -> Option<Value> {
    classifier_manager_status_from_path(std::path::Path::new(
        "/run/netqmon/classifier-manager-status.json",
    ))
}

pub(crate) async fn get_geo_settings(State(state): State<CollectorState>) -> Response {
    let (geo_directory, enabled) = {
        let inner = state.lock();
        (inner.geo_directory.clone(), inner.geo_provider.is_enabled())
    };
    let status = geo_updater::get_geo_status(&geo_directory, enabled);
    api_ok(json!(status))
}

#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct GeoUpdateRequest {
    pub(crate) city_url: Option<String>,
    pub(crate) asn_url: Option<String>,
}

pub(crate) async fn post_geo_update(
    State(state): State<CollectorState>,
    body: Option<Json<GeoUpdateRequest>>,
) -> Response {
    let payload = body.map(|b| b.0).unwrap_or_default();
    match tokio::task::spawn_blocking(move || update_and_reload_geo(&state, payload)).await {
        Ok(response) => response,
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "geo_update_error",
            &error.to_string(),
        ),
    }
}

pub(crate) fn update_and_reload_geo(state: &CollectorState, payload: GeoUpdateRequest) -> Response {
    let guard = match GeoUpdateGuard::try_acquire() {
        Ok(guard) => guard,
        Err(error) => {
            return api_error(
                StatusCode::CONFLICT,
                "geo_update_in_progress",
                &error.to_string(),
            );
        }
    };
    let geo_directory = state.lock().geo_directory.clone();
    let city = payload
        .city_url
        .unwrap_or_else(|| geo_updater::DEFAULT_CITY_SOURCE.to_owned());
    let asn = payload
        .asn_url
        .unwrap_or_else(|| geo_updater::DEFAULT_ASN_SOURCE.to_owned());

    match geo_updater::update_geo_databases_with_urls(&geo_directory, &city, &asn, &guard) {
        Ok((directory, updated_files)) => {
            let enabled = reload_geo_provider(state, &directory);
            let status = geo_updater::get_geo_status(&directory, enabled);
            api_ok(json!({
                "success": true,
                "message": "Geo databases updated and reloaded successfully",
                "updated_files": updated_files,
                "status": status,
            }))
        }
        Err(
            ref error @ GeoUpdateError::Partial {
                ref directory,
                ref updated,
                ref failed,
                ..
            },
        ) => {
            reload_geo_provider(state, directory);
            api_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({
                    "code": "geo_update_error",
                    "message": error.to_string(),
                    "updated": updated,
                    "failed": failed,
                }),
            )
        }
        Err(error) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "geo_update_error",
            &error.to_string(),
        ),
    }
}

pub(crate) fn reload_geo_provider(state: &CollectorState, directory: &FsPath) -> bool {
    let mut inner = state.lock();
    let load = netqmon_geo::LocalDbProvider::load(directory);
    for warning in &load.warnings {
        tracing::warn!(warning, "geo reload warning");
    }
    let enabled = load.provider.is_enabled();
    inner.geo_directory = directory.to_path_buf();
    inner.geo_provider = Arc::new(load.provider);
    *state
        .query_geo
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::clone(&inner.geo_provider);
    tracing::info!(enabled, directory = %directory.display(), "geo provider reloaded successfully");
    enabled
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReportingUpdate {
    pub(crate) enabled: bool,
}

pub(crate) async fn get_reporting(State(state): State<CollectorState>) -> Response {
    match crate::cloud_reporting::scheduler::install(&state)
        .and_then(|coordinator| coordinator.status(&state))
    {
        Ok(status) => api_ok(status),
        Err(error) => storage_error(error),
    }
}

pub(crate) async fn put_reporting(
    State(state): State<CollectorState>,
    Json(update): Json<ReportingUpdate>,
) -> Response {
    match crate::cloud_reporting::scheduler::install(&state)
        .and_then(|coordinator| coordinator.set_enabled(&state, update.enabled))
    {
        Ok(()) => api_ok(json!({ "enabled": update.enabled })),
        Err(error) => storage_error(error),
    }
}

pub(crate) async fn post_reporting_run(State(state): State<CollectorState>) -> Response {
    let coordinator = match crate::cloud_reporting::scheduler::install(&state) {
        Ok(coordinator) => coordinator,
        Err(error) => return storage_error(error),
    };
    match coordinator.start_manual(&state).await {
        Ok(report_id) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "schema_version": SCHEMA_VERSION,
                "data": { "status": "running", "report_id": report_id },
                "pagination": null,
            })),
        )
            .into_response(),
        Err(crate::cloud_reporting::scheduler::ManualStartError::Running) => api_error(
            StatusCode::CONFLICT,
            "reporting_running",
            "a recognition report is already running",
        ),
        Err(crate::cloud_reporting::scheduler::ManualStartError::Cooldown) => api_error(
            StatusCode::CONFLICT,
            "reporting_cooldown",
            "manual reporting is cooling down",
        ),
        Err(crate::cloud_reporting::scheduler::ManualStartError::Storage(error)) => {
            storage_error(error)
        }
    }
}
