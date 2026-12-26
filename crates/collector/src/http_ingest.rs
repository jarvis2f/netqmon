use crate::*;

pub(crate) fn public_router(state: CollectorState) -> Router {
    // Batch ingest is acknowledged only after it is committed, and a busy
    // gateway can legitimately need longer than the control-route deadline.
    // Bounding it here would turn a slow but successful batch into a retry, so
    // the ingest routes carry no request deadline; the agent's upload timeout
    // bounds the client side instead.
    let ingest = Router::new()
        .route(
            "/v1/ingest/quality",
            post(quality::ingest).layer(RequestBodyLimitLayer::new(
                netqmon_protocol::quality::WIRE_LIMIT,
            )),
        )
        .route("/v1/ingest/telemetry", post(telemetry))
        .route("/v1/ingest/samples", post(samples));
    #[cfg(test)]
    let ingest = ingest.route("/test/ingest-slow", post(slow_ingest_test_handler));
    let control = Router::new()
        .route(
            "/v1/agent/quality/config/sync",
            post(quality::sync).layer(RequestBodyLimitLayer::new(
                netqmon_protocol::quality::CONFIG_LIMIT,
            )),
        )
        .route("/health", get(health))
        .route("/v1/ingest/health", get(health))
        .route("/v1/ingest/enroll", post(enroll))
        .route("/v1/agent/policies/stream", get(agent_policy_stream));
    // The timeout layer only wraps routes registered before it, so the slow
    // test route joins the group first.
    #[cfg(test)]
    let control = control.route("/test/slow", get(slow_test_handler));
    control
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .merge(ingest)
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .with_state(state)
}

pub(crate) async fn agent_policy_stream(
    State(state): State<CollectorState>,
    identity: AgentIdentity,
    websocket: WebSocketUpgrade,
) -> Response {
    if let Err(error) =
        state
            .policy_hub
            .refresh_gateway(&state.policy_service, &identity.gateway_id, false)
    {
        tracing::error!(gateway_id = identity.gateway_id, %error, "could not build initial policy snapshot");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let mut response = websocket
        .max_message_size(netqmon_protocol::policy::POLICY_MAX_FRAME_BYTES)
        .max_frame_size(netqmon_protocol::policy::POLICY_MAX_FRAME_BYTES)
        .on_upgrade(move |mut socket| async move {
            let session = match state.policy_hub.replace_session_after_upgrade(&identity.gateway_id) {
                Ok(session) => session,
                Err(error) => {
                    tracing::error!(gateway_id = identity.gateway_id, %error, "could not register policy stream");
                    let _ = socket
                        .send(axum::extract::ws::Message::Close(Some(
                            axum::extract::ws::CloseFrame {
                                code: 1011,
                                reason: "policy hub unavailable".into(),
                            },
                        )))
                        .await;
                    return;
                }
            };
            policy::push::run_socket(
                socket,
                Arc::clone(&state.policy_service),
                state.policy_hub.clone(),
                session,
            )
            .await;
        });
    response.headers_mut().insert(
        netqmon_protocol::policy::POLICY_CAPABILITIES_HEADER,
        axum::http::HeaderValue::from_static(
            netqmon_protocol::policy::POLICY_CLIENT_TOTAL_CAPABILITY,
        ),
    );
    response
}

pub(crate) fn internal_router(state: CollectorState) -> Router {
    Router::new()
        .route("/internal/health", get(health))
        .route("/internal/realtime/stream", get(realtime_stream))
        .merge(auth::router())
        .merge(icons::router())
        .merge(policy::router())
        .merge(query_api::router())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            demo_read_only_guard,
        ))
        .with_state(state)
}

async fn demo_read_only_guard(
    State(state): State<CollectorState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    if state.is_demo() {
        let method = request.method();
        let is_mutating = matches!(
            *method,
            axum::http::Method::POST
                | axum::http::Method::PUT
                | axum::http::Method::DELETE
                | axum::http::Method::PATCH
        );
        let is_allowed_preview = *method == axum::http::Method::POST
            && request.uri().path() == "/internal/policies/preview";
        if is_mutating && !is_allowed_preview {
            return demo::read_only_rejection();
        }
    }
    next.run(request).await
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RealtimeStreamQuery {
    #[serde(default)]
    pub(crate) status_only: bool,
    #[serde(default)]
    pub(crate) summary: bool,
    #[serde(default)]
    pub(crate) clients: bool,
}

pub(crate) async fn realtime_stream(
    State(state): State<CollectorState>,
    Query(query): Query<RealtimeStreamQuery>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let (snapshot, receiver) = state.realtime_subscription();
    let initial = RealtimeEvent::Snapshot(snapshot);
    let events = stream::unfold(
        (Some(initial), receiver),
        move |(mut initial, mut receiver)| async move {
            loop {
                let include_history = initial.is_some();
                let event = if let Some(initial) = initial.take() {
                    initial
                } else {
                    loop {
                        match receiver.recv().await {
                            Ok(event) => break event,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                        }
                    }
                };
                let payload = if query.status_only {
                    let Some(payload) = event.status_json() else {
                        continue;
                    };
                    payload
                } else if query.summary {
                    event.summary_json(include_history, query.clients)
                } else {
                    event.json()
                }
                .unwrap_or_else(|_| "{\"code\":\"serialization_failed\"}".to_owned());
                return Some((
                    Ok(Event::default().event(event.name()).data(payload)),
                    (None, receiver),
                ));
            }
        },
    );
    Sse::new(events).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

pub(crate) async fn health(State(state): State<CollectorState>) -> Response {
    if state.traffic_engine_requires_reopen() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "traffic storage engine requires reopening",
        );
    }
    "ok".into_response()
}

#[cfg(test)]
pub(crate) async fn slow_test_handler() -> &'static str {
    tokio::time::sleep(Duration::from_millis(100)).await;
    "late"
}

/// Ingest routes carry no request deadline: a committed batch must be answered
/// rather than retried because it outlived the control-route timeout.
#[cfg(test)]
pub(crate) async fn slow_ingest_test_handler() -> &'static str {
    tokio::time::sleep(Duration::from_millis(100)).await;
    "late but answered"
}

pub(crate) async fn enroll(State(state): State<CollectorState>, body: Bytes) -> Response {
    let Ok(request) = EnrollRequest::decode(body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid protobuf enrollment request",
        );
    };
    if !state.enrollment_token_matches(&request.enrollment_token) {
        return error(StatusCode::UNAUTHORIZED, "invalid enrollment token");
    }
    if request.protocol_version != PROTOCOL_VERSION {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported protocol version",
        );
    }
    let enrollment = match state.enroll(&request) {
        Ok(enrollment) => enrollment,
        Err(EnrollError::GatewayAlreadyEnrolled) => {
            return error(
                StatusCode::CONFLICT,
                "an active gateway is already enrolled",
            );
        }
        Err(EnrollError::Random) => {
            return error(StatusCode::INTERNAL_SERVER_ERROR, "token generation failed");
        }
        Err(EnrollError::Storage) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "gateway persistence failed",
            );
        }
    };
    let response = EnrollResponse {
        gateway_id: enrollment.gateway_id,
        agent_token: enrollment.agent_token,
        protocol_version: PROTOCOL_VERSION,
    };
    let mut response = response.encode_to_vec().into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-protobuf"),
    );
    response
}

#[derive(Clone, Debug)]
pub(crate) struct AgentIdentity {
    pub(crate) gateway_id: String,
}

impl<S> FromRequestParts<S> for AgentIdentity
where
    CollectorState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = (StatusCode, &'static str);

    fn from_request_parts(
        parts: &mut Parts,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let result = (|| {
            let collector = CollectorState::from_ref(state);
            let Some(token) = bearer_token(&parts.headers) else {
                collector.record_ingest_rejection(
                    "missing_bearer_token",
                    StatusCode::UNAUTHORIZED.as_u16(),
                    None,
                    None,
                    "missing bearer token",
                );
                return Err((StatusCode::UNAUTHORIZED, "missing bearer token"));
            };
            let Some(gateway_id) = collector.authenticate(token) else {
                collector.record_ingest_rejection(
                    "invalid_agent_token",
                    StatusCode::UNAUTHORIZED.as_u16(),
                    None,
                    None,
                    "invalid agent token",
                );
                return Err((StatusCode::UNAUTHORIZED, "invalid agent token"));
            };
            Ok(Self { gateway_id })
        })();
        std::future::ready(result)
    }
}

pub(crate) async fn telemetry(
    State(state): State<CollectorState>,
    identity: AgentIdentity,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(encoding) = ContentEncoding::from_http_value(
        headers
            .get(CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
    ) else {
        state.record_ingest_rejection(
            "unsupported_content_encoding",
            StatusCode::UNSUPPORTED_MEDIA_TYPE.as_u16(),
            None,
            None,
            "unsupported content encoding",
        );
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported content encoding",
        );
    };
    let ingest_started = std::time::Instant::now();
    let encoded_bytes = body.len();
    let ingest_state = state.clone();
    let gateway_id = identity.gateway_id;
    let outcome = match tokio::task::spawn_blocking(move || {
        // Batches refused before ingest leave no other trace, so the reason is
        // logged here; otherwise an operator only sees the 4xx on the agent.
        let reject = |code: &'static str,
                      status: StatusCode,
                      message: &str,
                      batch: Option<&TelemetryBatch>| {
            ingest_state.record_ingest_rejection(code, status.as_u16(), None, None, message);
            tracing::warn!(
                gateway_id = %gateway_id,
                status = status.as_u16(),
                reason = message,
                encoded_bytes,
                flows = batch.map_or(0, |batch| batch.flows.len()),
                discovery_observations =
                    batch.map_or(0, |batch| batch.device_discovery_observations.len()),
                probe_results = batch.map_or(0, |batch| batch.probe_results.len()),
                "telemetry batch rejected before ingest"
            );
            error(status, message)
        };
        let batch = match decode_telemetry_batch(&body, encoding) {
            Ok(batch) => batch,
            Err(DecodeError::TooLarge) => {
                return Err(reject(
                    "payload_too_large",
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "decoded batch is too large",
                    None,
                ));
            }
            Err(_) => {
                return Err(reject(
                    "invalid_telemetry_batch",
                    StatusCode::BAD_REQUEST,
                    "invalid telemetry batch",
                    None,
                ));
            }
        };
        if let Err(metadata) = validate_batch_metadata(&batch) {
            let message = metadata.to_string();
            return Err(reject(
                "invalid_telemetry_batch",
                StatusCode::UNPROCESSABLE_ENTITY,
                &message,
                Some(&batch),
            ));
        }
        if batch.gateway_id != gateway_id {
            return Err(reject(
                "gateway_id_mismatch",
                StatusCode::FORBIDDEN,
                "gateway_id does not match agent token",
                Some(&batch),
            ));
        }
        if batch.flows.len() > MAX_FLOWS_PER_BATCH {
            return Err(reject(
                "payload_too_large",
                StatusCode::PAYLOAD_TOO_LARGE,
                "too many flows in telemetry batch",
                Some(&batch),
            ));
        }
        if batch.device_discovery_observations.len() > MAX_DISCOVERY_OBSERVATIONS_PER_BATCH {
            return Err(reject(
                "payload_too_large",
                StatusCode::PAYLOAD_TOO_LARGE,
                "too many device discovery observations in telemetry batch",
                Some(&batch),
            ));
        }
        if batch.probe_results.len() > MAX_PROBE_RESULTS_PER_BATCH
            || batch.probe_results.iter().any(|result| {
                matches!(
                    result.outcome.as_ref(),
                    Some(ProbeOutcome::Favicon(favicon))
                        if favicon.sha256.len() > MAX_HASHES_PER_FAVICON_RESULT
                            || favicon.sha256.iter().any(|digest| digest.len() != 32)
                )
            })
        {
            return Err(reject(
                "payload_too_large",
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid probe results",
                Some(&batch),
            ));
        }
        let flow_count = batch.flows.len();
        Ok((flow_count, ingest_state.accept_owned_batch(batch)))
    })
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(response)) => return response,
        Err(join_error) => {
            tracing::error!(%join_error, "telemetry ingest task failed");
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "telemetry ingestion failed",
            );
        }
    };
    let (flow_count, disposition) = outcome;
    let ingest_elapsed = ingest_started.elapsed();
    if ingest_elapsed >= std::time::Duration::from_secs(2) {
        tracing::warn!(
            elapsed_ms = u64::try_from(ingest_elapsed.as_millis()).unwrap_or(u64::MAX),
            flows = flow_count,
            encoded_bytes,
            "slow telemetry batch processing"
        );
    }
    match disposition {
        Ok(BatchDisposition::Accepted) => {
            state.clear_ingest_rejection();
            let requests = state.take_probe_requests();
            if requests.is_empty() {
                return StatusCode::NO_CONTENT.into_response();
            }
            let body = TelemetryResponse {
                probe_requests: requests,
            }
            .encode_to_vec();
            (
                StatusCode::OK,
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-protobuf"),
                )],
                body,
            )
                .into_response()
        }
        Ok(BatchDisposition::Duplicate) => {
            state.clear_ingest_rejection();
            StatusCode::OK.into_response()
        }
        Err(ingest_error) => {
            record_telemetry_ingest_error(&state, &ingest_error);
            telemetry_ingest_error_response(ingest_error)
        }
    }
}

fn record_telemetry_ingest_error(state: &CollectorState, ingest_error: &TelemetryIngestError) {
    match ingest_error {
        TelemetryIngestError::ClassifierUnavailable(classifier_error) => {
            state.record_ingest_rejection(
                "classifier_unavailable",
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                None,
                None,
                &format!("classifier unavailable: {classifier_error}"),
            );
        }
        TelemetryIngestError::Storage(storage_error) if is_capacity_exhausted(storage_error) => {
            let detail = storage_error.to_string();
            let (resource, env_var) = crate::classify_capacity_exhausted_resource(&detail);
            state.record_ingest_rejection(
                "capacity_exhausted",
                StatusCode::SERVICE_UNAVAILABLE.as_u16(),
                resource,
                env_var,
                &detail,
            );
        }
        TelemetryIngestError::Storage(storage_error) => {
            state.record_ingest_rejection(
                "storage_persistence_failed",
                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                None,
                None,
                &storage_error.to_string(),
            );
        }
    }
}

pub(crate) fn is_capacity_exhausted(error: &StorageError) -> bool {
    if let StorageError::Traffic(io_error) = error {
        return io_error.kind() == std::io::ErrorKind::StorageFull
            && io_error.to_string().contains("CapacityExhausted");
    }
    false
}

pub(crate) fn telemetry_ingest_error_response(ingest_error: TelemetryIngestError) -> Response {
    match ingest_error {
        TelemetryIngestError::ClassifierUnavailable(classifier_error) => {
            tracing::debug!(%classifier_error, "deferring telemetry until classifier is ready");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "classifier unavailable; retry telemetry batch",
            )
        }
        TelemetryIngestError::Storage(storage_error) if is_capacity_exhausted(&storage_error) => {
            tracing::warn!(%storage_error, "telemetry rejected due to traffic storage capacity exhaustion");
            let mut response = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "capacity_exhausted: telemetry storage capacity exhausted; retry batch",
            );
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        TelemetryIngestError::Storage(storage_error) => {
            tracing::warn!(%storage_error, ?storage_error, "telemetry persistence failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "telemetry persistence failed",
            )
        }
    }
}

pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
}

pub(crate) fn error(status: StatusCode, message: &str) -> Response {
    (status, message.to_owned()).into_response()
}

pub(crate) fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub(crate) fn random_hex(byte_count: usize) -> Result<String, getrandom::Error> {
    let mut bytes = vec![0; byte_count];
    fill(&mut bytes)?;
    let mut encoded = String::with_capacity(byte_count * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}

pub(crate) fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

pub(crate) fn spawn_realtime_publisher(state: &CollectorState) {
    let inner = Arc::downgrade(&state.inner);
    let interval = Duration::from_millis(realtime::DEFAULT_INTERVAL_MS);
    tokio::spawn(async move {
        let mut deadline = tokio::time::Instant::now() + interval;
        loop {
            tokio::time::sleep_until(deadline).await;
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let mut inner = inner.lock().unwrap_or_else(|error| error.into_inner());
            let now = tokio::time::Instant::now();
            inner.realtime.publish_if_due(now);
            deadline = now + interval;
        }
    });
}

pub(crate) fn spawn_endpoint_evidence_maintenance(state: &CollectorState) {
    let inner = Arc::downgrade(&state.inner);
    tokio::spawn(async move {
        loop {
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let result = tokio::task::spawn_blocking(move || {
                let mut inner = inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match &mut inner.storage {
                    Storage::Sqlite(sqlite) => {
                        Some(sqlite.maintain_endpoint_evidence(unix_time_ms()))
                    }
                    Storage::ClickHouse(_) => None,
                }
            })
            .await;
            let delay = match result {
                Ok(Some(Ok(delay))) => delay,
                Ok(None) => return,
                Ok(Some(Err(error))) => {
                    tracing::warn!(%error, "endpoint evidence cleanup failed");
                    Duration::from_secs(1)
                }
                Err(error) => {
                    tracing::warn!(%error, "endpoint evidence maintenance task failed");
                    Duration::from_secs(1)
                }
            };
            tokio::time::sleep(delay).await;
        }
    });
}

pub(crate) fn spawn_maintenance(
    state: CollectorState,
    interval: Duration,
    kind: MaintenanceKind,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mut backoff = Duration::from_millis(250);
            loop {
                let retention_guard = state.retention_lock.clone().lock_owned().await;
                let current = state.clone();
                let started = std::time::Instant::now();
                let result = tokio::task::spawn_blocking(move || {
                    let _retention_guard = retention_guard;
                    let now = unix_time_ms();
                    let result = current.run_maintenance_locked(kind, now);
                    if result.is_ok() || kind == MaintenanceKind::Retention {
                        current.maybe_checkpoint_sqlite_wal();
                    }
                    result
                })
                .await;
                let retry = match result {
                    Ok(Ok(compaction)) => {
                        tracing::info!(
                            ?kind,
                            ?compaction,
                            elapsed_ms = started.elapsed().as_millis(),
                            "storage maintenance completed"
                        );
                        false
                    }
                    Ok(Err(error)) => {
                        let retry = should_retry_maintenance_after_error(kind, &error);
                        tracing::error!(%error, ?kind, "storage maintenance failed");
                        if retry {
                            backoff = (backoff * 2).min(Duration::from_secs(10));
                        }
                        retry
                    }
                    Err(error) => {
                        tracing::error!(%error, ?kind, "storage maintenance task failed");
                        kind == MaintenanceKind::Retention
                    }
                };
                // Large compaction/checkpoint buffers are freed but glibc can
                // keep the pages in its arenas; return them to the OS so RSS
                // tracks live data instead of allocation history.
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                trim_allocator();
                if !retry {
                    break;
                }
                tokio::time::sleep(backoff).await;
            }
        }
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsPruneRoundOutcome {
    Drained,
    BacklogPending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DnsPruneRound {
    pub(crate) deleted: usize,
    pub(crate) outcome: DnsPruneRoundOutcome,
}

pub(crate) async fn run_dns_prune_round(
    state: CollectorState,
    budget: Duration,
    batch_size: usize,
) -> DnsPruneRound {
    let deadline = std::time::Instant::now() + budget;
    let mut deleted = 0usize;
    let mut attempted = 0usize;
    loop {
        let retention_guard = match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            state.retention_lock.clone().lock_owned(),
        )
        .await
        {
            Ok(guard) => guard,
            Err(_) => {
                return DnsPruneRound {
                    deleted,
                    outcome: DnsPruneRoundOutcome::BacklogPending,
                };
            }
        };
        if attempted > 0 && std::time::Instant::now() >= deadline {
            return DnsPruneRound {
                deleted,
                outcome: DnsPruneRoundOutcome::BacklogPending,
            };
        }
        attempted += 1;
        let current = state.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _retention_guard = retention_guard;
            let now = unix_time_ms();
            let result = current.prune_expired_dns(now, batch_size);
            if result.is_ok() {
                current.maybe_checkpoint_sqlite_wal();
            }
            result
        })
        .await;
        match result {
            Ok(Ok(batch)) => {
                deleted = deleted.saturating_add(batch.deleted);
                if batch.progress == DnsPruneProgress::Complete {
                    return DnsPruneRound {
                        deleted,
                        outcome: DnsPruneRoundOutcome::Drained,
                    };
                }
            }
            Ok(Err(error))
                if should_retry_maintenance_after_error(MaintenanceKind::Rollup, &error) =>
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "DNS expiry cleanup failed");
                return DnsPruneRound {
                    deleted,
                    outcome: DnsPruneRoundOutcome::BacklogPending,
                };
            }
            Err(error) => {
                tracing::warn!(%error, "DNS expiry worker failed");
                return DnsPruneRound {
                    deleted,
                    outcome: DnsPruneRoundOutcome::BacklogPending,
                };
            }
        }
        if std::time::Instant::now() >= deadline {
            return DnsPruneRound {
                deleted,
                outcome: DnsPruneRoundOutcome::BacklogPending,
            };
        }
        tokio::task::yield_now().await;
    }
}

pub(crate) fn spawn_dns_expiry_maintenance(state: CollectorState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let batch_size = crate::dns_prune_batch_rows();
        let budget = std::env::var("NETQMON_DNS_PRUNE_BUDGET_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .map_or(Duration::from_secs(2), Duration::from_millis);
        loop {
            let started = std::time::Instant::now();
            let round = run_dns_prune_round(state.clone(), budget, batch_size).await;
            tracing::info!(
                deleted = round.deleted,
                outcome = ?round.outcome,
                elapsed_ms = started.elapsed().as_millis(),
                "DNS expiry round completed"
            );
            if round.deleted > 0 {
                let checkpoint_state = state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    checkpoint_state.force_checkpoint_sqlite_wal();
                })
                .await;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    })
}

pub(crate) fn schedule_retention_continuation(state: CollectorState, dns_only: bool) {
    tokio::spawn(async move {
        let _ = run_dns_prune_round(
            state.clone(),
            Duration::from_secs(5),
            crate::dns_prune_batch_rows(),
        )
        .await;
        if dns_only {
            return;
        }
        let retention_guard = state.retention_lock.clone().lock_owned().await;
        let current = state.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _retention_guard = retention_guard;
            current.run_maintenance_locked(MaintenanceKind::Retention, unix_time_ms())
        })
        .await;
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::error!(%error, "retention continuation failed"),
            Err(error) => tracing::error!(%error, "retention continuation task failed"),
        }
    });
}

pub(crate) fn should_retry_maintenance_after_error(
    kind: MaintenanceKind,
    error: &StorageError,
) -> bool {
    kind == MaintenanceKind::Retention
        || matches!(
            error,
            StorageError::Sqlite(rusqlite::Error::SqliteFailure(code, _))
                if matches!(
                    code.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
}

pub(crate) fn spawn_classifier_probe(
    classifier: ClassifierHandle,
    license: Arc<license::LicenseCoordinator>,
) {
    tokio::spawn(async move {
        let mut was_ready = false;
        loop {
            let delay = match classifier.health() {
                Ok(()) => {
                    if !was_ready {
                        tracing::info!("classifier probe succeeded");
                        if license.status().is_ok_and(|status| status.activated) {
                            if let Err(error) = license.check().await {
                                tracing::warn!(%error, "license refresh after classifier recovery failed");
                            }
                        }
                    }
                    was_ready = true;
                    Duration::from_secs(30)
                }
                Err(error) => {
                    if was_ready {
                        tracing::warn!(%error, "classifier probe failed");
                    }
                    was_ready = false;
                    Duration::from_secs(1)
                }
            };
            tokio::time::sleep(delay).await;
        }
    });
}

pub(crate) fn spawn_mac_dataset_updates(
    state: CollectorState,
    path: PathBuf,
    source_url: String,
    interval: Duration,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let update_path = path.clone();
            let source_url = source_url.clone();
            let result =
                tokio::task::spawn_blocking(move || refresh_mac_dataset(&update_path, &source_url))
                    .await;
            match result {
                Ok(Ok(dataset)) => {
                    let entries = dataset.metadata.entry_count;
                    let mut inner = state.lock();
                    inner.device_identifier.replace_mac_dataset(dataset);
                    tracing::info!(entries, "MAC prefix dataset refreshed");
                }
                Ok(Err(error)) => tracing::warn!(%error, "MAC prefix dataset refresh failed"),
                Err(error) => tracing::warn!(%error, "MAC prefix dataset refresh task failed"),
            }
        }
    });
}

#[derive(Debug)]
pub(crate) enum EnrollError {
    GatewayAlreadyEnrolled,
    Random,
    Storage,
}
