use crate::*;

pub(crate) fn dpi_enabled_from_env() -> Result<bool, ConfigError> {
    match std::env::var("NETQMON_DPI_ENABLED")
        .unwrap_or_else(|_| "true".into())
        .as_str()
    {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ConfigError(
            "NETQMON_DPI_ENABLED must be true or false".into(),
        )),
    }
}

pub(crate) fn flow_sample_matching_enabled_from_env(
    dpi_enabled: bool,
) -> Result<bool, ConfigError> {
    match env::var("NETQMON_FLOW_SAMPLE_MATCHING_ENABLED") {
        Ok(value) => match value.as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(ConfigError(
                "NETQMON_FLOW_SAMPLE_MATCHING_ENABLED must be true or false".into(),
            )),
        },
        Err(env::VarError::NotPresent) => Ok(dpi_enabled),
        Err(_) => Err(ConfigError(
            "NETQMON_FLOW_SAMPLE_MATCHING_ENABLED is not valid Unicode".into(),
        )),
    }
}
pub(crate) async fn samples(
    State(state): State<CollectorState>,
    identity: AgentIdentity,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(encoding) = ContentEncoding::from_http_value(
        headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
    ) else {
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported content encoding",
        );
    };
    let batch = match netqmon_protocol::decode_flow_sample_batch(&body, encoding) {
        Ok(batch) => batch,
        Err(DecodeError::TooLarge) => {
            return error(StatusCode::PAYLOAD_TOO_LARGE, "sample batch too large");
        }
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid sample batch"),
    };
    if batch.gateway_id != identity.gateway_id {
        return error(
            StatusCode::FORBIDDEN,
            "gateway_id does not match agent token",
        );
    }
    if netqmon_protocol::validate_flow_sample_batch(&batch).is_err() {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid sample metadata or limits",
        );
    }
    if state.sampling.submit(batch) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "DPI disabled or sample queue full",
        )
    }
}
pub(crate) fn queue_policy_flow_decisions(
    hub: &PolicyHub,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
) {
    let Some(bundle) = hub.current_bundle(&batch.gateway_id) else {
        return;
    };
    let PolicyWireFrame::PolicySnapshot {
        controller_epoch,
        config_revision,
        policies,
        ..
    } = &bundle.frame
    else {
        return;
    };
    let now = policy::push::now_ms();
    let (application_block_supported, application_limit_supported) =
        hub.flow_capabilities(&batch.gateway_id);
    for (index, flow) in batch.flows.iter().enumerate() {
        tracing::debug!(
            target: "netqmon_collector::policy::flow_trace",
            gateway_id = batch.gateway_id,
            flow_scope = flow.scope,
            flow_lifecycle = flow.lifecycle,
            flow_packets = flow.packets,
            flow_upload_bytes = flow.upload_bytes,
            flow_download_bytes = flow.download_bytes,
            policy_flow_id = %flow.policy_flow_id,
            client_mac_bytes = flow.client_mac.len(),
            "received policy flow context"
        );
        let Some(policy_flow_id) =
            (!flow.policy_flow_id.is_empty()).then_some(flow.policy_flow_id.as_str())
        else {
            continue;
        };
        // Active/idle lifecycle notifications carry the observation time rather than
        // the flow's original sampling interval. They have no new classifier
        // evidence and must not revoke a still-leased exact verdict merely
        // because the sample lookup cannot overlap that synthetic interval.
        // End notifications, real packet deltas, and late classifier results
        // continue through the normal evaluation/revocation path.
        if matches!(
            FlowLifecycle::try_from(flow.lifecycle),
            Ok(FlowLifecycle::Active | FlowLifecycle::Idle)
        ) && flow.packets == 0
            && flow.upload_bytes == 0
            && flow.download_bytes == 0
        {
            continue;
        }
        let is_ended = flow.lifecycle == FlowLifecycle::Ended as i32;
        let is_internet = flow.scope == FlowScope::Internet as i32;
        let Some(client_mac) = canonical_mac(&flow.client_mac) else {
            hub.forget_flow_context(&batch.gateway_id, &batch.boot_id, policy_flow_id);
            if is_ended || !is_internet {
                let _ = hub.revoke_flow_if_active(
                    &batch.gateway_id,
                    &batch.boot_id,
                    controller_epoch,
                    *config_revision,
                    policy_flow_id,
                    now,
                );
            }
            continue;
        };
        if is_ended || !is_internet {
            hub.forget_flow_context(&batch.gateway_id, &batch.boot_id, policy_flow_id);
            let _ = hub.revoke_flow_if_active(
                &batch.gateway_id,
                &batch.boot_id,
                controller_epoch,
                *config_revision,
                policy_flow_id,
                now,
            );
            continue;
        }
        let Some(attribution) = attributions.get(index) else {
            continue;
        };
        tracing::debug!(
            target: "netqmon_collector::policy::flow_trace",
            gateway_id = batch.gateway_id,
            boot_id = batch.boot_id,
            config_revision,
            policy_flow_id,
            classification_at_ms = now,
            client_port = flow.client_port,
            ip_version = flow.ip_version,
            protocol = flow.protocol,
            direction = flow.direction,
            application_id = attribution.application_id,
            application_confidence = attribution.application_confidence,
            "classified policy flow"
        );
        let request = policy::PolicyPreviewRequest {
            gateway_id: batch.gateway_id.clone(),
            client_mac,
            application_id: attribution.application_id.clone(),
            category_id: attribution.category_id.clone(),
            application_confidence: attribution.application_confidence,
            scope: "internet".to_owned(),
            at_ms: now,
        };
        let context_generation = hub.remember_flow_context(
            &batch.gateway_id,
            &batch.boot_id,
            policy_flow_id,
            flow.protocol,
            request.clone(),
            now,
        );
        // This evaluation selects the intended rule. The Agent still verifies its
        // runtime capability and policy revision before applying any command.
        let evaluated = policy::evaluate_preview(
            &request,
            policies,
            application_block_supported,
            application_limit_supported,
        );
        let (verdict, policy_ids) = policy::flow_command_decision(&evaluated);
        if let Some(verdict) = verdict.filter(|_| !policy_ids.is_empty() && policy_ids.len() <= 16)
            && let Some(ttl_ms) = match flow.protocol {
                17 => Some(30_000),
                6 => Some(120_000),
                _ => None,
            }
            && let Some(expires_at_ms) =
                policy::flow_verdict_expiry(&bundle.frame, &policy_ids, now, ttl_ms)
        {
            let command_id = uuid::Uuid::new_v4().to_string();
            tracing::debug!(
                target: "netqmon_collector::policy::flow_trace",
                command_id,
                gateway_id = batch.gateway_id,
                boot_id = batch.boot_id,
                config_revision,
                policy_flow_id,
                classification_at_ms = now,
                command_issued_at_ms = now,
                client_port = flow.client_port,
                ip_version = flow.ip_version,
                protocol = flow.protocol,
                direction = flow.direction,
                ?verdict,
                operation = "Upsert",
                policy_ids = ?policy_ids,
                "evaluated application flow command"
            );
            let command = PolicyWireFrame::FlowCommand {
                wire_version: POLICY_WIRE_VERSION,
                gateway_id: batch.gateway_id.clone(),
                boot_id: batch.boot_id.clone(),
                controller_epoch: controller_epoch.clone(),
                config_revision: *config_revision,
                command_id,
                policy_flow_id: policy_flow_id.to_owned(),
                operation: FlowCommandOperation::Upsert,
                verdict: Some(verdict),
                policy_ids,
                expires_at_ms,
                issued_at_ms: now,
            };
            let queued = context_generation.map_or_else(
                || Err("flow evaluation context backpressure".to_owned()),
                |generation| hub.queue_flow_command_for_context(command, generation),
            );
            if let Err(error) = queued {
                tracing::warn!(gateway_id = batch.gateway_id, policy_flow_id, %error, "could not queue application flow command");
            }
        } else if let Err(error) = hub.revoke_flow_if_active(
            &batch.gateway_id,
            &batch.boot_id,
            controller_epoch,
            *config_revision,
            policy_flow_id,
            now,
        ) {
            tracing::warn!(gateway_id = batch.gateway_id, policy_flow_id, %error, "could not queue application flow revoke");
        }
    }
}

pub(crate) fn canonical_mac(value: &[u8]) -> Option<String> {
    (value.len() == 6).then(|| {
        value
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

#[cfg(test)]
pub(crate) fn apply_sample_result(
    inner: &mut CollectorInner,
    cached: &dpi::CachedResult,
) -> Result<Vec<(TelemetryBatch, FlowAttribution)>, StorageError> {
    let batch = sample_batch(cached);
    let mut service_bindings = std::mem::take(&mut inner.service_bindings);
    let classified = classify_batch(
        &inner.storage,
        &inner.classifier,
        inner.geo_provider.as_ref(),
        &mut service_bindings,
        &inner.dns_domains,
        &mut inner.favicon_endpoints,
        &batch,
        &[Some(dpi::SampleAnalysis {
            dpi: cached.result.clone(),
            signatures: cached.signatures.clone(),
        })],
        false,
    );
    inner.service_bindings = service_bindings;
    let attributions = match classified {
        Ok(attributions) => attributions,
        Err(TelemetryIngestError::ClassifierUnavailable(classifier_error)) => {
            tracing::debug!(%classifier_error, "skipping late DPI update while classifier is unavailable");
            return Ok(Vec::new());
        }
        Err(TelemetryIngestError::Storage(error)) => return Err(error),
    };
    commit_sample_result(inner, cached, &batch, &attributions)
}

pub(crate) fn sample_batch(cached: &dpi::CachedResult) -> TelemetryBatch {
    let key = &cached.key;
    let flow = netqmon_protocol::v1::FlowDelta {
        ip_version: key.ip_version,
        protocol: key.protocol,
        client_ip: key.client_ip.clone(),
        client_port: key.client_port,
        remote_ip: key.remote_ip.clone(),
        remote_port: key.remote_port,
        first_seen_unix_ms: key.first_seen_unix_ms,
        last_seen_unix_ms: cached.last_packet_ms,
        policy_flow_id: cached.policy_flow_ids.first().cloned().unwrap_or_default(),
        ..Default::default()
    };
    TelemetryBatch {
        gateway_id: cached.gateway.clone(),
        boot_id: cached.boot.clone(),
        sent_at: cached.last_packet_ms,
        flows: vec![flow],
        ..Default::default()
    }
}

pub(crate) fn process_sample(
    shared: &Arc<Mutex<CollectorInner>>,
    cached: &dpi::CachedResult,
    processing_guard: &MutexGuard<'_, ClassificationWriter>,
) -> Result<Vec<(TelemetryBatch, FlowAttribution)>, StorageError> {
    let batch = sample_batch(cached);
    let (mut work, domains, recent_dns_domains) = {
        let mut inner = shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let domains = resolve_batch_domains(&inner.storage, &batch)?;
        let recent_dns_domains = resolve_evicted_dns_domains(
            &inner.storage,
            &inner.dns_domains,
            &batch,
            &[Some(dpi::SampleAnalysis {
                dpi: cached.result.clone(),
                signatures: cached.signatures.clone(),
            })],
            &domains,
        )?;
        (
            processing_guard.take_work(&mut inner),
            domains,
            recent_dns_domains,
        )
    };
    let classified = classify_resolved_batch(
        &work.classifier,
        work.geo_provider.as_ref(),
        &mut work.service_bindings,
        &work.dns_domains,
        &mut work.favicon_endpoints,
        &batch,
        &[Some(dpi::SampleAnalysis {
            dpi: cached.result.clone(),
            signatures: cached.signatures.clone(),
        })],
        false,
        &domains,
        &recent_dns_domains,
        None,
    );
    let mut inner = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    work.restore(&mut inner);
    match classified {
        Ok(attributions) => {
            let decisions = commit_sample_result(&mut inner, cached, &batch, &attributions)?;
            Ok(decisions)
        }
        Err(TelemetryIngestError::ClassifierUnavailable(error)) => {
            tracing::debug!(%error, "skipping late DPI update while classifier is unavailable");
            Ok(Vec::new())
        }
        Err(TelemetryIngestError::Storage(error)) => Err(error),
    }
}

pub(crate) fn commit_sample_result(
    inner: &mut CollectorInner,
    cached: &dpi::CachedResult,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
) -> Result<Vec<(TelemetryBatch, FlowAttribution)>, StorageError> {
    inner.reclassify_sample_in_all_directions(
        &cached.gateway,
        &batch.flows[0],
        &attributions[0],
    )?;
    if let Some(handoff) = &inner.quality_attribution {
        handoff.traffic(
            &cached.gateway,
            &cached.boot,
            &batch.flows[0],
            &attributions[0],
        );
    }
    let contexts = inner
        .policy_flow_contexts
        .matching(cached, std::time::Instant::now())
        .into_iter()
        .map(|context| {
            let mut decision_batch = batch.clone();
            decision_batch.flows[0] = context;
            (decision_batch, attributions[0].clone())
        })
        .collect::<Vec<_>>();
    let context_flow_ids = contexts
        .iter()
        .flat_map(|(batch, _)| batch.flows.iter().map(|flow| flow.policy_flow_id.clone()))
        .collect::<Vec<_>>();
    tracing::debug!(
        target: "netqmon_collector::policy::flow_trace",
        gateway_id = cached.gateway,
        boot_id = cached.boot,
        flow_ids = ?cached.policy_flow_ids,
        context_flow_ids = ?context_flow_ids,
        sample_ip_version = cached.key.ip_version,
        sample_protocol = cached.key.protocol,
        sample_client_ip = ?cached.key.client_ip,
        sample_client_port = cached.key.client_port,
        sample_remote_ip = ?cached.key.remote_ip,
        sample_remote_port = cached.key.remote_port,
        sample_first_seen_unix_ms = cached.key.first_seen_unix_ms,
        sample_last_packet_ms = cached.last_packet_ms,
        context_count = contexts.len(),
        application_id = %attributions[0].application_id,
        application_confidence = attributions[0].application_confidence,
        classification_reason = %attributions[0].reason,
        "completed asynchronous flow sample classification"
    );
    Ok(contexts)
}

pub(crate) const ATTRIBUTION_TRAFFIC_CAPACITY: usize = 8192;
pub(crate) const ATTRIBUTION_QUALITY_CAPACITY: usize = 2048;
pub(crate) const ATTRIBUTION_DROP_WINDOW_MS: u64 = 10 * 60 * 1000;
const ATTRIBUTION_UNKNOWN: &str = "unattributed";

pub(crate) fn merge_attribution_value(
    current: &mut Option<String>,
    incoming: Option<String>,
) -> bool {
    let Some(value) = incoming else { return false };
    if let Some(old) = current {
        if *old == value || old == ATTRIBUTION_UNKNOWN {
            return false;
        }
        match (old.starts_with("protocol:"), value.starts_with("protocol:")) {
            (false, true) => return false,
            (true, false) => *old = value,
            _ => *old = ATTRIBUTION_UNKNOWN.into(),
        }
    } else {
        *current = Some(value);
    }
    true
}

#[derive(Default)]
struct TrafficPending {
    client: Option<String>,
    application: Option<String>,
}

#[derive(Default)]
struct QualityAttributionStaging {
    traffic_order: std::collections::VecDeque<(String, Vec<u8>)>,
    traffic_map: std::collections::HashMap<(String, Vec<u8>), TrafficPending>,
    quality_order: std::collections::VecDeque<(String, String, String)>,
    quality_set: std::collections::HashSet<(String, String, String)>,
    closed: bool,
}

pub(crate) struct QualityAttributionHandoff {
    pub(crate) enabled_until: std::sync::atomic::AtomicU64,
    pub(crate) dropped: std::sync::atomic::AtomicU64,
    pub(crate) last_drop_ms: std::sync::atomic::AtomicU64,
    staging: std::sync::Mutex<QualityAttributionStaging>,
    ready: std::sync::Condvar,
}

pub(crate) enum QualityAttributionUpdate {
    Traffic {
        gateway: String,
        key: Vec<u8>,
        client: Option<String>,
        application: Option<String>,
    },
    Quality {
        gateway: String,
        stream: String,
        flow: String,
    },
}

impl QualityAttributionHandoff {
    pub(crate) fn new() -> Self {
        Self {
            enabled_until: std::sync::atomic::AtomicU64::new(0),
            dropped: std::sync::atomic::AtomicU64::new(0),
            last_drop_ms: std::sync::atomic::AtomicU64::new(0),
            staging: std::sync::Mutex::new(QualityAttributionStaging::default()),
            ready: std::sync::Condvar::new(),
        }
    }

    pub(crate) fn record_drop(&self) {
        self.record_drop_at(crate::unix_time_ms());
    }

    pub(crate) fn record_drop_at(&self, now_ms: u64) {
        self.last_drop_ms
            .store(now_ms, std::sync::atomic::Ordering::Relaxed);
        let dropped = self
            .dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .wrapping_add(1);
        if dropped.is_power_of_two() {
            tracing::warn!(dropped, "quality attribution handoff lost updates");
        }
    }

    pub(crate) fn has_recent_drop(&self, now_ms: u64) -> bool {
        let last = self.last_drop_ms.load(std::sync::atomic::Ordering::Relaxed);
        last > 0 && now_ms.saturating_sub(last) < ATTRIBUTION_DROP_WINDOW_MS
    }

    pub(crate) fn enqueue_quality(&self, gateway: &str, stream: &str, flow: &str) -> bool {
        let mut guard = self
            .staging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return false;
        }
        let id = (gateway.to_owned(), stream.to_owned(), flow.to_owned());
        if guard.quality_set.contains(&id) {
            return true;
        }
        if guard.quality_set.len() >= ATTRIBUTION_QUALITY_CAPACITY {
            drop(guard);
            self.record_drop();
            return false;
        }
        let was_empty = guard.traffic_order.is_empty() && guard.quality_order.is_empty();
        guard.quality_set.insert(id.clone());
        guard.quality_order.push_back(id);
        drop(guard);
        if was_empty {
            self.ready.notify_one();
        }
        true
    }

    pub(crate) fn enqueue_traffic_raw(
        &self,
        gateway: String,
        key: Vec<u8>,
        client: Option<String>,
        application: Option<String>,
    ) -> bool {
        if client.is_none() && application.is_none() {
            return true;
        }
        let mut guard = self
            .staging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.closed {
            return false;
        }
        let id = (gateway, key);
        if let Some(existing) = guard.traffic_map.get_mut(&id) {
            merge_attribution_value(&mut existing.client, client);
            merge_attribution_value(&mut existing.application, application);
            return true;
        }
        if guard.traffic_map.len() >= ATTRIBUTION_TRAFFIC_CAPACITY {
            drop(guard);
            self.record_drop();
            return false;
        }
        let was_empty = guard.traffic_order.is_empty() && guard.quality_order.is_empty();
        guard.traffic_map.insert(
            id.clone(),
            TrafficPending {
                client,
                application,
            },
        );
        guard.traffic_order.push_back(id);
        drop(guard);
        if was_empty {
            self.ready.notify_one();
        }
        true
    }

    pub(crate) fn drain_batch(&self, max_items: usize) -> Option<Vec<QualityAttributionUpdate>> {
        let mut guard = self
            .staging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.traffic_order.is_empty() && guard.quality_order.is_empty() && !guard.closed {
            guard = self
                .ready
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if guard.traffic_order.is_empty() && guard.quality_order.is_empty() && guard.closed {
            return None;
        }
        let mut batch = Vec::with_capacity(
            max_items.min(guard.traffic_order.len() + guard.quality_order.len()),
        );
        let quality_quota = (max_items / 2).max(1);
        while batch.len() < quality_quota {
            let Some(id) = guard.quality_order.pop_front() else {
                break;
            };
            guard.quality_set.remove(&id);
            batch.push(QualityAttributionUpdate::Quality {
                gateway: id.0,
                stream: id.1,
                flow: id.2,
            });
        }
        while batch.len() < max_items {
            let Some(id) = guard.traffic_order.pop_front() else {
                break;
            };
            if let Some(pending) = guard.traffic_map.remove(&id) {
                batch.push(QualityAttributionUpdate::Traffic {
                    gateway: id.0,
                    key: id.1,
                    client: pending.client,
                    application: pending.application,
                });
            }
        }
        while batch.len() < max_items {
            let Some(id) = guard.quality_order.pop_front() else {
                break;
            };
            guard.quality_set.remove(&id);
            batch.push(QualityAttributionUpdate::Quality {
                gateway: id.0,
                stream: id.1,
                flow: id.2,
            });
        }
        Some(batch)
    }

    #[cfg(test)]
    pub(crate) fn close(&self) {
        let mut guard = self
            .staging
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.closed = true;
        drop(guard);
        self.ready.notify_all();
    }

    pub(crate) fn traffic(
        &self,
        gateway: &str,
        boot: &str,
        flow: &netqmon_protocol::v1::FlowDelta,
        attribution: &FlowAttribution,
    ) {
        if self
            .enabled_until
            .load(std::sync::atomic::Ordering::Relaxed)
            <= crate::unix_time_ms()
            || gateway.len() > 128
            || boot.is_empty()
            || flow.first_seen_unix_ms == 0
        {
            return;
        }
        let (application, _) = query_api::effective_application_id(
            &attribution.application_id,
            &attribution.protocol_id,
        );
        let application = (application != "unknown" && application.len() <= 192)
            .then(|| application.into_owned());
        let client = (flow.client_mac.len() == 6 && flow.client_mac != [0; 6])
            .then(|| query_api::format_mac(&flow.client_mac));
        if client.is_some() || application.is_some() {
            self.enqueue_traffic_raw(
                gateway.to_owned(),
                netqmon_protocol::quality::attribution_key(boot, flow),
                client,
                application,
            );
        }
    }
}
