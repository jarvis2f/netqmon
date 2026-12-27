use std::collections::{BTreeSet, HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use netqmon_storage::{ClickHouseStorage, Storage};
use rusqlite::params;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::CollectorState;

use super::evaluator::{
    ClientPolicyPreview, PolicyPreviewRequest, PolicyPreviewResult, evaluate_client_policies,
    evaluate_preview,
};
use super::model::{MAX_REQUEST_BYTES, PolicySpecV1};
use super::push::FlowEnforcementStats;
use super::service::{MutationResult, PolicyDeployment, PolicyFailure};
use super::validation::{
    KnownSelectors, STANDARD_POLICY_CATEGORIES, ValidationIssue, is_named_selector,
    normalize_and_validate,
};

const SCHEMA_VERSION: u8 = 1;
const DEFAULT_PAGE_SIZE: u32 = 20;
const MAX_PAGE_SIZE: u32 = 100;

pub(crate) fn router() -> Router<CollectorState> {
    Router::new()
        .route("/internal/policies", get(list).post(create))
        .route(
            "/internal/policies/republish",
            axum::routing::post(republish),
        )
        .route("/internal/policies/options", get(options))
        .route("/internal/policies/preview", axum::routing::post(preview))
        .route("/internal/policies/validate", axum::routing::post(validate))
        .route("/internal/policies/deployment", get(deployment))
        .route("/internal/policies/events", get(events))
        .route(
            "/internal/policies/{id}",
            get(detail).put(update).delete(delete),
        )
        .route(
            "/internal/policies/{id}/enabled",
            axum::routing::patch(set_enabled),
        )
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
}

fn default_preview_confidence() -> f64 {
    1.0
}

fn default_preview_scope() -> String {
    "internet".to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiPreviewRequest {
    gateway_id: String,
    client_mac: String,
    #[serde(default)]
    application_id: String,
    #[serde(default)]
    category_id: String,
    #[serde(default = "default_preview_confidence")]
    application_confidence: f64,
    #[serde(default = "default_preview_scope")]
    scope: String,
    at_ms: i64,
    #[serde(default)]
    draft_spec: Option<PolicySpecV1>,
    #[serde(default)]
    draft_policy_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct ApiPreviewResponse {
    #[serde(flatten)]
    application: PolicyPreviewResult,
    #[serde(flatten)]
    client: ClientPolicyPreview,
    draft_included: bool,
}

#[derive(Clone, Debug, Serialize)]
struct PolicyDeploymentResponse {
    #[serde(flatten)]
    deployment: PolicyDeployment,
    flow_enforcement: FlowEnforcementStats,
}

async fn preview(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let mut request: ApiPreviewRequest = match parse_body(body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    request.gateway_id = request.gateway_id.trim().to_owned();
    let Some(client_mac) = super::validation::normalize_mac(&request.client_mac) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_preview",
            "client_mac must be a canonical six-byte MAC address",
            None,
        );
    };
    request.client_mac = client_mac;
    request.application_id = request.application_id.trim().to_owned();
    request.category_id = request.category_id.trim().to_owned();
    if request.category_id.is_empty() {
        "unknown".clone_into(&mut request.category_id);
    }
    if request.gateway_id.is_empty()
        || request.gateway_id.len() > 128
        || request.application_id.len() > 128
        || request.category_id.len() > 128
        || request.application_id.chars().any(char::is_control)
        || request.category_id.chars().any(char::is_control)
        || !request.application_confidence.is_finite()
        || !(0.0..=1.0).contains(&request.application_confidence)
        || request.at_ms < 0
    {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_preview",
            "preview identity, confidence, or timestamp is invalid",
            None,
        );
    }
    if let Some(draft) = request.draft_spec.as_mut() {
        let issues = normalize_and_validate(draft, None);
        if !issues.is_empty() {
            return validation_failure(&issues);
        }
        if draft.gateway_id != request.gateway_id {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_preview",
                "draft_spec.gateway_id must match preview gateway_id",
                None,
            );
        }
    }
    let result = tokio::task::spawn_blocking(move || -> Result<ApiPreviewResponse, Box<Response>> {
        match registered_gateway(&state, &request.gateway_id) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "gateway was not found",
                    None,
                )));
            }
            Err(_) => return Err(Box::new(store_unavailable())),
        }
        let (_, mut policies) = state
            .policy_service
            .snapshot(&request.gateway_id)
            .map_err(|err| Box::new(failure(err)))?;
        let draft_included = if let Some(mut draft) = request.draft_spec {
            // Preview evaluates the draft as active so operators can verify behavior before enabling.
            draft.enabled = true;
            if let Some(replace_id) = request.draft_policy_id.as_deref() {
                policies.retain(|entry| entry.id != replace_id);
                policies.push(netqmon_protocol::policy::PolicySnapshotEntry {
                    id: replace_id.to_owned(),
                    spec: draft,
                });
            } else {
                policies.push(netqmon_protocol::policy::PolicySnapshotEntry {
                    id: "__draft__".to_owned(),
                    spec: draft,
                });
            }
            true
        } else {
            false
        };
        let deployment = state
            .policy_service
            .deployment(&request.gateway_id)
            .map_err(|err| Box::new(failure(err)))?;
        let client_preview = evaluate_client_policies(
            &request.gateway_id,
            &request.client_mac,
            &request.scope,
            request.at_ms,
            &policies,
            matches!(
                deployment.capabilities.client_block.as_str(),
                "supported" | "degraded"
            ),
            matches!(
                deployment.capabilities.client_limit.as_str(),
                "supported" | "degraded"
            ),
            deployment.capabilities.client_total_limit == "supported",
        );
        let application_preview = if request.application_id.is_empty() {
            let (explanation_code, explanation) = if client_preview.client_matched_policies.is_empty()
            {
                (
                    "client_only_no_match",
                    "No enabled client-level policy matches this client and time window.",
                )
            } else if client_preview.selected_client_verdict == "block" {
                (
                    "client_block_selected",
                    "A client-level block policy matches this client in the evaluated time window.",
                )
            } else if !client_preview.active_client_limits.is_empty() {
                (
                    "client_limit_selected",
                    "One or more client-level rate limits match this client in the evaluated time window.",
                )
            } else {
                (
                    "client_only_matched",
                    "Client-level policies matched this client.",
                )
            };
            PolicyPreviewResult {
                matched_policies: Vec::new(),
                selected_block_verdict: "none".to_owned(),
                active_limits: Vec::new(),
                explanation: explanation.to_owned(),
                explanation_code: explanation_code.to_owned(),
                unsupported_reasons: client_preview.client_unsupported_reasons.clone(),
            }
        } else {
            let eval_request = PolicyPreviewRequest {
                gateway_id: request.gateway_id,
                client_mac: request.client_mac,
                application_id: request.application_id,
                category_id: request.category_id,
                application_confidence: request.application_confidence,
                scope: request.scope,
                at_ms: request.at_ms,
            };
            evaluate_preview(
                &eval_request,
                &policies,
                matches!(
                    deployment.capabilities.application_block.as_str(),
                    "supported" | "degraded"
                ),
                deployment.capabilities.application_limit == "supported",
            )
        };
        Ok(ApiPreviewResponse {
            application: application_preview,
            client: client_preview,
            draft_included,
        })
    })
    .await;
    match result {
        Ok(Ok(data)) => success(StatusCode::OK, data),
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy preview worker failed");
            store_unavailable()
        }
    }
}

async fn list(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    query: Result<Query<PolicyListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                error.body_text(),
                None,
            );
        }
    };
    let Some(gateway_id) = query.gateway_id.filter(|value| !value.trim().is_empty()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "gateway_id is required",
            None,
        );
    };
    let (page, page_size) = match parse_page(query.page, query.page_size) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        match registered_gateway(&state, &gateway_id) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "gateway was not found",
                    None,
                )));
            }
            Err(_) => return Err(Box::new(store_unavailable())),
        }
        state
            .policy_service
            .list(&gateway_id, page, page_size)
            .map_err(|err| Box::new(failure(err)))
    })
    .await;
    match result {
        Ok(Ok(data)) => success(StatusCode::OK, data),
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy list worker failed");
            store_unavailable()
        }
    }
}

async fn detail(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let result = tokio::task::spawn_blocking(move || state.policy_service.detail(&id)).await;
    match result {
        Ok(Ok(data)) => success(StatusCode::OK, data),
        Ok(Err(error)) => failure(error),
        Err(error) => {
            tracing::error!(%error, "policy detail worker failed");
            store_unavailable()
        }
    }
}

async fn events(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    query: Result<Query<PolicyListQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                error.body_text(),
                None,
            );
        }
    };
    let Some(gateway_id) = query.gateway_id.filter(|value| !value.trim().is_empty()) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "gateway_id is required",
            None,
        );
    };
    let (page, page_size) = match parse_page(query.page, query.page_size) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        match registered_gateway(&state, &gateway_id) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "gateway was not found",
                    None,
                )));
            }
            Err(_) => return Err(Box::new(store_unavailable())),
        }
        state
            .policy_service
            .gateway_events(&gateway_id, page, page_size)
            .map_err(|err| Box::new(failure(err)))
    })
    .await;
    match result {
        Ok(Ok(data)) => success(StatusCode::OK, data),
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy events worker failed");
            store_unavailable()
        }
    }
}

async fn create(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let session = match require_session(&state, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let expected_revision = match parse_if_match(&headers) {
        Ok(revision) => revision,
        Err(response) => return response,
    };
    let spec: PolicySpecV1 = match parse_body(body) {
        Ok(spec) => spec,
        Err(response) => return response,
    };
    let worker_state = state.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        let (spec, errors, warnings, app_categories) =
            match validate_spec(&worker_state, spec, None, false) {
                Ok(result) => result,
                Err(error) => return Err(Box::new(policy_lookup_failure(error))),
            };
        if !errors.is_empty() {
            return Err(Box::new(validation_failure(&errors)));
        }
        let result = worker_state.policy_service.create_with_catalog(
            &spec,
            &session.user_id,
            expected_revision,
            app_categories.as_ref(),
        );
        Ok((result, warnings))
    })
    .await;
    match result {
        Ok(Ok((mutation, warnings))) => {
            mutation_response(&state, mutation, StatusCode::CREATED, &warnings)
        }
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy create worker failed");
            store_unavailable()
        }
    }
}

async fn update(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let session = match require_session(&state, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let expected_revision = match parse_if_match(&headers) {
        Ok(revision) => revision,
        Err(response) => return response,
    };
    let expected_version = match parse_policy_version(&headers) {
        Ok(version) => version,
        Err(response) => return response,
    };
    let spec: PolicySpecV1 = match parse_body(body) {
        Ok(spec) => spec,
        Err(response) => return response,
    };
    let worker_state = state.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        let (spec, errors, warnings, app_categories) =
            match validate_spec(&worker_state, spec, Some(&id), false) {
                Ok(result) => result,
                Err(error) => return Err(Box::new(policy_lookup_failure(error))),
            };
        if !errors.is_empty() {
            return Err(Box::new(validation_failure(&errors)));
        }
        let result = worker_state.policy_service.update_with_catalog(
            &id,
            &spec,
            &session.user_id,
            expected_revision,
            expected_version,
            app_categories.as_ref(),
        );
        Ok((result, warnings))
    })
    .await;
    match result {
        Ok(Ok((mutation, warnings))) => {
            mutation_response(&state, mutation, StatusCode::OK, &warnings)
        }
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy update worker failed");
            store_unavailable()
        }
    }
}

async fn delete(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let session = match require_session(&state, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let expected_revision = match parse_if_match(&headers) {
        Ok(revision) => revision,
        Err(response) => return response,
    };
    let worker_state = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        worker_state
            .policy_service
            .delete(&id, &session.user_id, expected_revision)
    })
    .await;
    match result {
        Ok(Ok(result)) => {
            publish_mutation(&state, &result);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(error)) => failure(error),
        Err(error) => {
            tracing::error!(%error, "policy delete worker failed");
            store_unavailable()
        }
    }
}

async fn republish(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    query: Result<Query<GatewayQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let session = match require_session(&state, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                error.body_text(),
                None,
            );
        }
    };
    let gateway_id = query.gateway_id;
    let worker_state = state.clone();
    let worker_gateway = gateway_id.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        match registered_gateway(&worker_state, &worker_gateway) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "gateway was not found",
                    None,
                )));
            }
            Err(_) => return Err(Box::new(store_unavailable())),
        }
        worker_state
            .policy_service
            .republish(&worker_gateway, &session.user_id)
            .map_err(|err| Box::new(failure(err)))
    })
    .await;
    match result {
        Ok(Ok(revision)) => {
            crate::policy::push::schedule_refresh(
                std::sync::Arc::clone(&state.policy_service),
                state.policy_hub.clone(),
                gateway_id,
            );
            success(
                StatusCode::OK,
                json!({ "desired_revision": revision, "changed": true }),
            )
        }
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy republish worker failed");
            store_unavailable()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnabledRequest {
    enabled: bool,
}

async fn set_enabled(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let session = match require_session(&state, &headers).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let expected_revision = match parse_if_match(&headers) {
        Ok(revision) => revision,
        Err(response) => return response,
    };
    let expected_version = match parse_policy_version(&headers) {
        Ok(version) => version,
        Err(response) => return response,
    };
    let request: EnabledRequest = match parse_body(body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let worker_state = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        let app_categories = if request.enabled {
            worker_state
                .policy_service
                .detail(&id)
                .ok()
                .and_then(|detail| {
                    application_categories_catalog(&worker_state, &detail.policy.spec.gateway_id)
                        .ok()
                })
        } else {
            None
        };
        worker_state.policy_service.set_enabled_with_catalog(
            &id,
            request.enabled,
            &session.user_id,
            expected_revision,
            expected_version,
            app_categories.as_ref(),
        )
    })
    .await;
    match result {
        Ok(mutation) => mutation_response(&state, mutation, StatusCode::OK, &[]),
        Err(error) => {
            tracing::error!(%error, "policy toggle worker failed");
            store_unavailable()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateRequest {
    spec: PolicySpecV1,
    #[serde(default)]
    policy_id: Option<String>,
}

async fn validate(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let request: ValidateRequest = match parse_body(body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let result = tokio::task::spawn_blocking(move || {
        validate_spec(&state, request.spec, request.policy_id.as_deref(), true)
    })
    .await;
    let (spec, errors, warnings, _) = match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => return policy_lookup_failure(error),
        Err(error) => {
            tracing::error!(%error, "policy validate worker failed");
            return store_unavailable();
        }
    };
    let valid = errors.is_empty();
    let normalized_spec = valid.then_some(spec);
    success(
        StatusCode::OK,
        json!({
            "normalized_spec": normalized_spec,
            "errors": errors,
            "warnings": warnings,
            "valid": valid,
        }),
    )
}

async fn deployment(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    query: Result<Query<GatewayQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                error.body_text(),
                None,
            );
        }
    };
    let result = tokio::task::spawn_blocking(move || -> Result<_, Box<Response>> {
        match registered_gateway(&state, &query.gateway_id) {
            Ok(true) => {}
            Ok(false) => {
                return Err(Box::new(api_error(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "gateway was not found",
                    None,
                )));
            }
            Err(_) => return Err(Box::new(store_unavailable())),
        }
        let mut data = state
            .policy_service
            .deployment(&query.gateway_id)
            .map_err(|err| Box::new(failure(err)))?;
        let macs: BTreeSet<String> = data
            .policies
            .iter()
            .flat_map(|policy| policy.traffic_metrics.iter().map(|m| m.mac.clone()))
            .collect();
        if !macs.is_empty()
            && let Ok(names) = lookup_client_names(&state, &query.gateway_id, &macs)
        {
            for policy in &mut data.policies {
                for metric in &mut policy.traffic_metrics {
                    if let Some(name) = names.get(&metric.mac) {
                        metric.client_name = Some(name.clone());
                    }
                }
            }
        }
        let flow_enforcement = state.policy_hub.flow_enforcement_stats(&query.gateway_id);
        Ok(PolicyDeploymentResponse {
            deployment: data,
            flow_enforcement,
        })
    })
    .await;
    match result {
        Ok(Ok(data)) => success(StatusCode::OK, data),
        Ok(Err(response)) => *response,
        Err(error) => {
            tracing::error!(%error, "policy deployment worker failed");
            store_unavailable()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyListQuery {
    gateway_id: Option<String>,
    page: Option<u32>,
    page_size: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayQuery {
    gateway_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionsQuery {
    gateway_id: Option<String>,
    kind: Option<String>,
    q: Option<String>,
    page: Option<u32>,
    page_size: Option<u32>,
}

async fn options(
    State(state): State<CollectorState>,
    headers: HeaderMap,
    query: Result<Query<OptionsQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(response) = require_session(&state, &headers).await {
        return response;
    }
    let Query(query) = match query {
        Ok(query) => query,
        Err(error) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                error.body_text(),
                None,
            );
        }
    };
    let kind = query.kind.as_deref().unwrap_or("gateways");
    if !matches!(kind, "gateways" | "clients" | "applications" | "categories") {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "kind must be gateways, clients, applications, or categories",
            None,
        );
    }
    let (page, page_size) = match parse_page(query.page, query.page_size) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let search = query.q.as_deref().unwrap_or_default().trim();
    if search.chars().count() > 128 {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "q must not exceed 128 characters",
            None,
        );
    }
    if kind != "gateways" && query.gateway_id.is_none() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "gateway_id is required for this option kind",
            None,
        );
    }
    let kind = kind.to_owned();
    let search = search.to_owned();
    let result = tokio::task::spawn_blocking(move || {
        if kind != "gateways" {
            match state
                .query()
                .storage
                .gateway()
                .map(|gateway| {
                    gateway.is_some_and(|gateway| {
                        Some(gateway.id.as_str()) == query.gateway_id.as_deref()
                    })
                })
                .map_err(|error| error.to_string())
            {
                Ok(true) => {}
                Ok(false) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        policy_options(
            &state,
            query.gateway_id.as_deref(),
            &kind,
            &search,
            page,
            page_size,
        )
        .map(Some)
    })
    .await;
    match result {
        Ok(Ok(Some(value))) => success(StatusCode::OK, value),
        Ok(Ok(None)) => api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "gateway was not found",
            None,
        ),
        Ok(Err(error)) => policy_lookup_failure(error),
        Err(error) => {
            tracing::error!(%error, "policy options worker failed");
            store_unavailable()
        }
    }
}

fn policy_options(
    state: &CollectorState,
    requested_gateway: Option<&str>,
    kind: &str,
    search: &str,
    page: u32,
    page_size: u32,
) -> Result<Value, PolicyLookupError> {
    let inner = state.query();
    let gateway = inner.storage.gateway().map_err(|error| error.to_string())?;
    let Some(gateway) = gateway else {
        if kind == "gateways" {
            return Ok(json!({ "items": [], "total": 0, "page": page, "page_size": page_size }));
        }
        return Err("no gateway is registered".to_owned().into());
    };
    if requested_gateway.is_some_and(|requested| requested != gateway.id) {
        return Err("gateway was not found".to_owned().into());
    }
    let gateway_id = gateway.id.clone();
    let offset = i64::from(page.saturating_sub(1)) * i64::from(page_size);
    if kind == "gateways" {
        if !search.is_empty()
            && !gateway_id
                .to_ascii_lowercase()
                .contains(&search.to_ascii_lowercase())
        {
            return Ok(json!({ "items": [], "total": 0, "page": page, "page_size": page_size }));
        }
        return Ok(json!({
            "items": [{ "id": gateway_id, "name": gateway_id.clone() }],
            "total": 1,
            "page": page,
            "page_size": page_size,
        }));
    }

    let classifier = inner.classifier.clone();
    if matches!(kind, "applications" | "categories") {
        let mut candidate_ids = BTreeSet::new();
        if kind == "categories" {
            for category in STANDARD_POLICY_CATEGORIES {
                candidate_ids.insert((*category).to_owned());
            }
        }
        if let Ok((_, saved_policies)) = state.policy_service.snapshot(&gateway_id) {
            for entry in saved_policies {
                let ids = if kind == "applications" {
                    &entry.spec.selectors.applications
                } else {
                    &entry.spec.selectors.categories
                };
                for id in ids {
                    if is_named_selector(id) {
                        candidate_ids.insert(id.clone());
                    }
                }
            }
        }
        if let Some(traffic) = &state.traffic_queries {
            drop(inner);
            let observed = crate::query_api::store::serve_result(traffic, |queries| {
                queries
                    .policy_named_ids(&gateway_id, kind)
                    .map_err(PolicyLookupError::from)
            })?;
            candidate_ids.extend(observed);
        } else if let Some(clickhouse) = inner.storage.clickhouse_storage().cloned() {
            drop(inner);
            let observed = clickhouse_named_ids(&clickhouse, &gateway_id, kind)?;
            candidate_ids.extend(observed);
        } else {
            drop(inner);
        }
        if kind == "applications" && !search.is_empty() {
            let lowered = search.to_ascii_lowercase();
            let underscored = lowered.replace([' ', '-'], "_");
            for probe in [lowered, underscored] {
                if is_named_selector(&probe)
                    && !candidate_ids.contains(&probe)
                    && classifier.application_metadata(&probe).is_some()
                {
                    candidate_ids.insert(probe);
                }
            }
        }
        let search_lower = search.to_ascii_lowercase();
        let mut enriched: Vec<(String, String)> = candidate_ids
            .into_iter()
            .filter(|id| is_named_selector(id))
            .map(|id| {
                let name = if kind == "applications" {
                    classifier
                        .application_metadata(&id)
                        .map_or_else(|| id.clone(), |meta| meta.name)
                } else {
                    id.clone()
                };
                (id, name)
            })
            .filter(|(id, name)| {
                search_lower.is_empty()
                    || id.to_ascii_lowercase().contains(&search_lower)
                    || name.to_ascii_lowercase().contains(&search_lower)
            })
            .collect();
        enriched.sort_by(|left, right| {
            left.1
                .to_ascii_lowercase()
                .cmp(&right.1.to_ascii_lowercase())
                .then_with(|| left.0.cmp(&right.0))
        });
        let total = u64::try_from(enriched.len()).unwrap_or(u64::MAX);
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        let items: Vec<Value> = enriched
            .into_iter()
            .skip(skip)
            .take(page_size as usize)
            .map(|(id, name)| json!({ "id": id, "name": name }))
            .collect();
        return Ok(json!({
            "items": items,
            "page": page,
            "page_size": page_size,
            "total": total,
        }));
    }

    let result = options_result(&PolicyOptionsQuery {
        storage: &inner.storage,
        gateway_id: &gateway_id,
        kind,
        search,
        page,
        page_size,
        offset,
    })?;
    drop(inner);
    Ok(result)
}

fn clickhouse_named_ids(
    clickhouse: &ClickHouseStorage,
    gateway_id: &str,
    kind: &str,
) -> Result<BTreeSet<String>, String> {
    let gw = clickhouse_literal(gateway_id);
    let query = match kind {
        "applications" => format!(
            "SELECT application_id AS id FROM (
                SELECT application_id FROM flow_sessions FINAL
                WHERE gateway_id = {gw} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
                UNION DISTINCT
                SELECT application_id FROM traffic_application_minute FINAL
                WHERE gateway_id = {gw} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
             )"
        ),
        "categories" => format!(
            "SELECT category_id AS id FROM (
                SELECT category_id FROM flow_sessions FINAL
                WHERE gateway_id = {gw} AND category_id IS NOT NULL AND category_id NOT IN ('', 'unknown')
                UNION DISTINCT
                SELECT category_id FROM traffic_application_minute FINAL
                WHERE gateway_id = {gw} AND category_id IS NOT NULL AND category_id NOT IN ('', 'unknown')
             )"
        ),
        _ => return Err("unsupported option kind".to_owned()),
    };
    Ok(clickhouse_rows(clickhouse, &query)?
        .into_iter()
        .filter_map(|row| row["id"].as_str().map(str::to_owned))
        .filter(|id| is_named_selector(id))
        .collect())
}

fn lookup_client_names(
    state: &CollectorState,
    gateway_id: &str,
    macs: &BTreeSet<String>,
) -> Result<HashMap<String, String>, String> {
    if macs.is_empty() {
        return Ok(HashMap::new());
    }
    let inner = state.query();
    if let Some(connection) = inner.storage.sqlite_connection() {
        let mut statement = connection
            .prepare(
                "SELECT mac, COALESCE(NULLIF(display_name, ''), NULLIF(hostname, ''), '')
                 FROM devices WHERE gateway_id = ?1",
            )
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([gateway_id], |row| {
                let mac_bytes: Vec<u8> = row.get(0)?;
                let mac = crate::query_api::format_mac(&mac_bytes).to_ascii_uppercase();
                let name: String = row.get(1)?;
                Ok((mac, name))
            })
            .map_err(|error| error.to_string())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| error.to_string())?;
        return Ok(rows
            .into_iter()
            .filter(|(mac, name)| macs.contains(mac) && !name.is_empty())
            .collect());
    }
    let Some(clickhouse) = inner.storage.clickhouse_storage().cloned() else {
        return Ok(HashMap::new());
    };
    drop(inner);
    let mac_list: Vec<String> = macs.iter().cloned().collect();
    let rows = clickhouse_rows(
        &clickhouse,
        &format!(
            "SELECT upper(mac) AS mac, coalesce(nullIf(display_name, ''), nullIf(hostname, ''), '') AS name
             FROM devices FINAL WHERE gateway_id = {} AND upper(mac) IN ({})",
            clickhouse_literal(gateway_id),
            selector_literals(&mac_list),
        ),
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let mac = row["mac"].as_str()?.to_owned();
            let name = row["name"].as_str()?.to_owned();
            (!name.is_empty()).then_some((mac, name))
        })
        .collect())
}

fn application_categories_catalog(
    state: &CollectorState,
    gateway_id: &str,
) -> Result<HashMap<String, HashSet<String>>, PolicyLookupError> {
    if let Some(traffic_queries) = &state.traffic_queries {
        return crate::query_api::store::serve_result(traffic_queries, |queries| {
            queries
                .policy_application_categories(gateway_id)
                .map_err(PolicyLookupError::from)
        });
    }
    let inner = state.query();
    let Some(clickhouse) = inner.storage.clickhouse_storage().cloned() else {
        return Ok(HashMap::new());
    };
    drop(inner);
    let gw = clickhouse_literal(gateway_id);
    let rows = clickhouse_rows(
        &clickhouse,
        &format!(
            "SELECT application_id, category_id FROM (
                SELECT application_id, category_id FROM flow_sessions FINAL
                WHERE gateway_id = {gw} AND application_id NOT IN ('', 'unknown') AND NOT startsWith(application_id, 'protocol:')
                  AND category_id IS NOT NULL AND category_id NOT IN ('', 'unknown')
                UNION DISTINCT
                SELECT application_id, category_id FROM traffic_application_minute FINAL
                WHERE gateway_id = {gw} AND application_id NOT IN ('', 'unknown') AND NOT startsWith(application_id, 'protocol:')
                  AND category_id IS NOT NULL AND category_id NOT IN ('', 'unknown')
             )"
        ),
    )?;
    let mut map = HashMap::<String, HashSet<String>>::new();
    for row in rows {
        if let (Some(app), Some(cat)) =
            (row["application_id"].as_str(), row["category_id"].as_str())
            && is_named_selector(app)
            && is_named_selector(cat)
        {
            map.entry(app.to_owned())
                .or_default()
                .insert(cat.to_owned());
        }
    }
    Ok(map)
}

#[cfg(test)]
mod options_concurrency_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn file_backed_options_do_not_wait_for_writer_state() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().canonicalize().unwrap().join("options.db");
        let state = CollectorState::open("test-token", &db_path).unwrap();
        state
            .lock()
            .storage
            .save_gateway("gw-1", "router", "test", &[7; 32], 1)
            .unwrap();
        let guard = state.lock();
        let worker_state = state.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let kinds: &[&str] = &["clients", "applications", "categories"];
            for kind in kinds {
                let result = policy_options(&worker_state, Some("gw-1"), kind, "", 1, 100);
                if tx.send(result).is_err() {
                    return;
                }
            }
        });
        let results: Vec<_> = (0..3)
            .map(|_| rx.recv_timeout(Duration::from_secs(2)))
            .collect();
        drop(guard);
        worker.join().unwrap();
        for result in results {
            assert!(result.unwrap().is_ok());
        }
    }
}

struct PolicyOptionsQuery<'a> {
    storage: &'a Storage,
    gateway_id: &'a str,
    kind: &'a str,
    search: &'a str,
    page: u32,
    page_size: u32,
    offset: i64,
}

fn options_result(query: &PolicyOptionsQuery<'_>) -> Result<Value, String> {
    let items = match query.kind {
        "clients" => option_clients(
            query.storage,
            query.gateway_id,
            query.search,
            query.page_size,
            query.offset,
        )?,
        "applications" => option_applications(
            query.storage,
            query.gateway_id,
            query.search,
            query.page_size,
            query.offset,
        )?,
        "categories" => option_categories(
            query.storage,
            query.gateway_id,
            query.search,
            query.page_size,
            query.offset,
        )?,
        _ => return Err("unsupported option kind".to_owned()),
    };
    Ok(json!({
        "items": items,
        "page": query.page,
        "page_size": query.page_size,
        "total": items_total(query.storage, query.gateway_id, query.kind, query.search)?,
    }))
}

fn option_clients(
    storage: &Storage,
    gateway_id: &str,
    search: &str,
    page_size: u32,
    offset: i64,
) -> Result<Vec<Value>, String> {
    if let Some(connection) = storage.sqlite_connection() {
        let mut statement = connection
            .prepare(
                "SELECT mac, COALESCE(NULLIF(display_name, ''), NULLIF(hostname, ''), '')
                 FROM devices WHERE gateway_id = ?1
                   AND (?2 = '' OR instr(lower(hex(mac)), lower(replace(?2, ':', ''))) > 0
                        OR instr(lower(display_name), lower(?2)) > 0 OR instr(lower(hostname), lower(?2)) > 0)
                 ORDER BY COALESCE(NULLIF(display_name, ''), NULLIF(hostname, ''), hex(mac)), mac
                 LIMIT ?3 OFFSET ?4",
            )
            .map_err(|error| error.to_string())?;
        return statement
            .query_map(
                params![gateway_id, search, i64::from(page_size), offset],
                |row| {
                    let mac_bytes: Vec<u8> = row.get(0)?;
                    let mac = crate::query_api::format_mac(&mac_bytes).to_ascii_uppercase();
                    let name: String = row.get(1)?;
                    let name = if name.is_empty() { mac.clone() } else { name };
                    Ok(json!({ "id": mac, "mac": mac, "name": name, "gateway_id": gateway_id }))
                },
            )
            .map_err(|error| error.to_string())?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|error| error.to_string());
    }
    let clickhouse = storage
        .clickhouse_storage()
        .ok_or_else(|| "storage backend unavailable".to_owned())?;
    let filter = clickhouse_search(
        "concat(mac, ' ', ifNull(display_name, ''), ' ', ifNull(hostname, ''))",
        search,
    );
    let rows = clickhouse_rows(
        clickhouse,
        &format!(
            "SELECT mac, coalesce(nullIf(display_name, ''), nullIf(hostname, ''), mac) AS name
             FROM devices FINAL WHERE gateway_id = {} AND {} ORDER BY name, mac LIMIT {} OFFSET {}",
            clickhouse_literal(gateway_id),
            filter,
            page_size,
            offset
        ),
    )?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let mac = row["mac"].as_str().unwrap_or_default();
            let name = row["name"].as_str().unwrap_or(mac);
            json!({ "id": mac, "mac": mac, "name": name, "gateway_id": gateway_id })
        })
        .collect())
}

fn option_applications(
    storage: &Storage,
    gateway_id: &str,
    search: &str,
    page_size: u32,
    offset: i64,
) -> Result<Vec<Value>, String> {
    let clickhouse = storage
        .clickhouse_storage()
        .ok_or_else(|| "traffic query engine required for local policy options".to_owned())?;
    let filter = clickhouse_search("application_id", search);
    let ids: Vec<String> = clickhouse_rows(clickhouse, &format!(
        "SELECT application_id FROM (
            SELECT application_id FROM flow_sessions FINAL WHERE gateway_id = {} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
            UNION DISTINCT SELECT application_id FROM traffic_application_minute FINAL WHERE gateway_id = {} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
         ) WHERE {}
         ORDER BY application_id LIMIT {} OFFSET {}",
        clickhouse_literal(gateway_id), clickhouse_literal(gateway_id), filter, page_size, offset
    ))?
    .into_iter()
    .filter_map(|row| row["application_id"].as_str().map(str::to_owned))
    .collect();
    Ok(ids
        .into_iter()
        .map(|id| json!({ "id": id, "name": id }))
        .collect())
}

fn option_categories(
    storage: &Storage,
    gateway_id: &str,
    search: &str,
    page_size: u32,
    offset: i64,
) -> Result<Vec<Value>, String> {
    let clickhouse = storage
        .clickhouse_storage()
        .ok_or_else(|| "traffic query engine required for local policy options".to_owned())?;
    let filter = clickhouse_search("category_id", search);
    let ids: Vec<String> = clickhouse_rows(clickhouse, &format!(
        "SELECT category_id FROM (
            SELECT category_id FROM flow_sessions FINAL WHERE gateway_id = {} AND category_id IS NOT NULL AND category_id != '' AND category_id != 'unknown'
            UNION DISTINCT SELECT category_id FROM traffic_application_minute FINAL WHERE gateway_id = {} AND category_id IS NOT NULL AND category_id != '' AND category_id != 'unknown'
         ) WHERE {} ORDER BY category_id LIMIT {} OFFSET {}",
        clickhouse_literal(gateway_id), clickhouse_literal(gateway_id), filter, page_size, offset
    ))?
    .into_iter()
    .filter_map(|row| row["category_id"].as_str().map(str::to_owned))
    .collect();
    Ok(ids
        .into_iter()
        .map(|id| json!({ "id": id, "name": id }))
        .collect())
}

fn items_total(
    storage: &Storage,
    gateway_id: &str,
    kind: &str,
    search: &str,
) -> Result<u64, String> {
    if let Some(connection) = storage.sqlite_connection() {
        let count: i64 = match kind {
            "clients" => connection.query_row(
                "SELECT COUNT(*) FROM devices WHERE gateway_id = ?1
                 AND (?2 = '' OR instr(lower(hex(mac)), lower(replace(?2, ':', ''))) > 0 OR instr(lower(display_name), lower(?2)) > 0 OR instr(lower(hostname), lower(?2)) > 0)",
                params![gateway_id, search], |row| row.get(0),
            ).map_err(|error| error.to_string())?,
            "applications" | "categories" => {
                return Err("traffic query engine required for local policy options".to_owned());
            }
            _ => return Err("unsupported option kind".to_owned()),
        };
        return Ok(u64::try_from(count).unwrap_or(0));
    }
    let clickhouse = storage
        .clickhouse_storage()
        .ok_or_else(|| "storage backend unavailable".to_owned())?;
    let query = match kind {
        "clients" => {
            let filter = clickhouse_search(
                "concat(mac, ' ', ifNull(display_name, ''), ' ', ifNull(hostname, ''))",
                search,
            );
            format!(
                "SELECT count() AS total FROM devices FINAL WHERE gateway_id = {} AND {filter}",
                clickhouse_literal(gateway_id)
            )
        }
        "applications" => {
            let filter = clickhouse_search("application_id", search);
            format!("SELECT count() AS total FROM (
                SELECT application_id FROM flow_sessions FINAL WHERE gateway_id = {} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
                UNION DISTINCT SELECT application_id FROM traffic_application_minute FINAL WHERE gateway_id = {} AND application_id NOT IN ('unknown', '') AND NOT startsWith(application_id, 'protocol:')
             ) WHERE {filter}", clickhouse_literal(gateway_id), clickhouse_literal(gateway_id))
        }
        "categories" => {
            let filter = clickhouse_search("category_id", search);
            format!("SELECT count() AS total FROM (
                SELECT category_id FROM flow_sessions FINAL WHERE gateway_id = {} AND category_id IS NOT NULL AND category_id != '' AND category_id != 'unknown'
                UNION DISTINCT SELECT category_id FROM traffic_application_minute FINAL WHERE gateway_id = {} AND category_id IS NOT NULL AND category_id != '' AND category_id != 'unknown'
             ) WHERE {filter}", clickhouse_literal(gateway_id), clickhouse_literal(gateway_id))
        }
        _ => return Err("unsupported option kind".to_owned()),
    };
    let data = clickhouse
        .client()
        .query_json(&query)
        .map_err(|error| error.to_string())?;
    Ok(data["data"]
        .as_array()
        .and_then(|items| items.first())
        .and_then(|item| {
            item["total"]
                .as_u64()
                .or_else(|| item["total"].as_str()?.parse().ok())
        })
        .unwrap_or(0))
}

fn policy_catalog(
    state: &CollectorState,
    spec: &PolicySpecV1,
) -> Result<KnownSelectors, PolicyLookupError> {
    let inner = state.query();
    let registered = inner.storage.gateway().map_err(|error| error.to_string())?;
    let gateway_exists = registered
        .as_ref()
        .is_some_and(|gateway| gateway.id == spec.gateway_id);
    let mut known = KnownSelectors {
        gateway_exists,
        ..KnownSelectors::default()
    };
    if !gateway_exists {
        return Ok(known);
    }
    let classifier = inner.classifier.clone();
    if let Some(traffic_queries) = &state.traffic_queries
        && let Some(connection) = inner.storage.sqlite_connection()
    {
        known = sqlite_client_only_selector_catalog(connection, spec)?;
        drop(inner);
        let (apps, cats) = crate::query_api::store::serve_result(traffic_queries, |queries| {
            queries
                .policy_known_selectors(
                    &spec.gateway_id,
                    &spec.selectors.applications,
                    &spec.selectors.categories,
                )
                .map_err(PolicyLookupError::from)
        })?;
        known.applications.extend(apps);
        known.categories.extend(cats);
        add_standard_and_classifier_metadata(&mut known, &classifier, spec);
        return Ok(known);
    }
    if inner.storage.sqlite_connection().is_some() {
        return Err(
            "traffic query engine required for local policy selector catalog"
                .to_owned()
                .into(),
        );
    }

    let clickhouse = inner
        .storage
        .clickhouse_storage()
        .cloned()
        .ok_or_else(|| "storage backend unavailable".to_owned())?;
    drop(inner);
    known = clickhouse_selector_catalog(&clickhouse, spec)?;
    add_standard_and_classifier_metadata(&mut known, &classifier, spec);
    Ok(known)
}

fn sqlite_client_only_selector_catalog(
    connection: &rusqlite::Connection,
    spec: &PolicySpecV1,
) -> Result<KnownSelectors, String> {
    let mut known = KnownSelectors {
        gateway_exists: true,
        ..KnownSelectors::default()
    };
    if spec.selectors.clients.is_empty() {
        return Ok(known);
    }
    let mut clauses = Vec::new();
    let mut values = vec![rusqlite::types::Value::Text(spec.gateway_id.clone())];
    for selector in &spec.selectors.clients {
        let parameter = values.len() + 1;
        clauses.push(format!(
            "SELECT ?{parameter} AS selector_id
             WHERE EXISTS(SELECT 1 FROM devices WHERE gateway_id = ?1
                          AND upper(hex(mac)) = upper(replace(?{parameter}, ':', '')))"
        ));
        values.push(rusqlite::types::Value::Text(selector.clone()));
    }
    let mut statement = connection
        .prepare(&clauses.join(" UNION ALL "))
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map(rusqlite::params_from_iter(values.iter()), |row| {
            row.get::<_, String>(0)
        })
        .map_err(|error| error.to_string())?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|error| error.to_string())?;
    for selector in rows {
        known.clients.insert(selector);
    }
    Ok(known)
}

fn clickhouse_selector_catalog(
    clickhouse: &ClickHouseStorage,
    spec: &PolicySpecV1,
) -> Result<KnownSelectors, String> {
    let mut known = KnownSelectors {
        gateway_exists: true,
        ..KnownSelectors::default()
    };
    let gateway = clickhouse_literal(&spec.gateway_id);
    let clients = selector_literals(&spec.selectors.clients);
    let applications = selector_literals(&spec.selectors.applications);
    let categories = selector_literals(&spec.selectors.categories);
    let mut selects = Vec::new();
    if !clients.is_empty() {
        selects.push(format!(
            "SELECT 'client' AS kind, upper(mac) AS selector_id FROM devices FINAL WHERE gateway_id = {gateway} AND upper(mac) IN ({clients})"
        ));
    }
    if !applications.is_empty() {
        selects.push(format!(
            "SELECT 'application' AS kind, application_id AS selector_id FROM flow_sessions FINAL WHERE gateway_id = {gateway} AND application_id IN ({applications})"
        ));
        selects.push(format!(
            "SELECT 'application' AS kind, application_id AS selector_id FROM traffic_application_minute FINAL WHERE gateway_id = {gateway} AND application_id IN ({applications})"
        ));
    }
    if !categories.is_empty() {
        selects.push(format!(
            "SELECT 'category' AS kind, category_id AS selector_id FROM flow_sessions FINAL WHERE gateway_id = {gateway} AND category_id IN ({categories})"
        ));
        selects.push(format!(
            "SELECT 'category' AS kind, category_id AS selector_id FROM traffic_application_minute FINAL WHERE gateway_id = {gateway} AND category_id IN ({categories})"
        ));
    }
    if !selects.is_empty() {
        for row in clickhouse_rows(clickhouse, &selects.join(" UNION ALL "))? {
            let selector = row["selector_id"].as_str().unwrap_or_default().to_owned();
            insert_known_selector(
                &mut known,
                row["kind"].as_str().unwrap_or_default(),
                selector,
            );
        }
    }
    Ok(known)
}

fn insert_known_selector(known: &mut KnownSelectors, kind: &str, selector: String) {
    match kind {
        "client" => {
            known.clients.insert(selector);
        }
        "application" => {
            known.applications.insert(selector);
        }
        "category" => {
            known.categories.insert(selector);
        }
        _ => {}
    }
}

fn add_standard_and_classifier_metadata(
    known: &mut KnownSelectors,
    classifier: &crate::classifier::ClassifierHandle,
    spec: &PolicySpecV1,
) {
    for category in STANDARD_POLICY_CATEGORIES {
        known.categories.insert((*category).to_owned());
    }
    for application in &spec.selectors.applications {
        if is_named_selector(application) && classifier.application_metadata(application).is_some()
        {
            known.applications.insert(application.clone());
        }
    }
}

fn selector_literals(selectors: &[String]) -> String {
    selectors
        .iter()
        .map(|selector| clickhouse_literal(selector))
        .collect::<Vec<_>>()
        .join(", ")
}

fn clickhouse_rows(storage: &ClickHouseStorage, query: &str) -> Result<Vec<Value>, String> {
    let result = storage
        .client()
        .query_json(query)
        .map_err(|error| error.to_string())?;
    Ok(result["data"].as_array().cloned().unwrap_or_default())
}

fn clickhouse_search(column: &str, search: &str) -> String {
    if search.is_empty() {
        "1".to_owned()
    } else {
        format!(
            "positionCaseInsensitiveUTF8(toString({column}), {}) > 0",
            clickhouse_literal(search)
        )
    }
}

fn clickhouse_literal(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn registered_gateway(state: &CollectorState, gateway_id: &str) -> Result<bool, String> {
    state
        .query()
        .storage
        .gateway()
        .map(|gateway| gateway.is_some_and(|gateway| gateway.id == gateway_id))
        .map_err(|error| error.to_string())
}

#[allow(clippy::type_complexity)]
fn validate_spec(
    state: &CollectorState,
    mut spec: PolicySpecV1,
    exclude_policy_id: Option<&str>,
    include_overlap_issue: bool,
) -> Result<
    (
        PolicySpecV1,
        Vec<ValidationIssue>,
        Vec<String>,
        Option<HashMap<String, HashSet<String>>>,
    ),
    PolicyLookupError,
> {
    let structural_errors = normalize_and_validate(&mut spec, None);
    if spec.selectors.clients.len() > 32
        || spec.selectors.applications.len() > 32
        || spec.selectors.categories.len() > 16
        || spec.selectors.clients.iter().any(|value| value.len() > 32)
        || spec
            .selectors
            .applications
            .iter()
            .any(|value| value.len() > 128)
        || spec
            .selectors
            .categories
            .iter()
            .any(|value| value.len() > 128)
        || spec.gateway_id.is_empty()
    {
        return Ok((spec, structural_errors, Vec::new(), None));
    }
    let known = policy_catalog(state, &spec)?;
    let mut errors = normalize_and_validate(&mut spec, Some(&known));
    let app_categories = if spec.enabled
        && spec.action.kind == super::model::ActionKind::Limit
        && (!spec.selectors.applications.is_empty() || !spec.selectors.categories.is_empty())
        && known.gateway_exists
    {
        Some(application_categories_catalog(state, &spec.gateway_id)?)
    } else {
        None
    };
    if include_overlap_issue
        && errors.is_empty()
        && let Err(PolicyFailure::LimitOverlapUnsupported) =
            state
                .policy_service
                .check_overlap(&spec, exclude_policy_id, app_categories.as_ref())
    {
        errors.push(ValidationIssue {
            path: "action".to_owned(),
            code: "limit_overlap_unsupported".to_owned(),
            message: "application-level limits must not overlap for the same client".to_owned(),
        });
    }
    let mut warnings = Vec::new();
    if spec.action.kind == super::model::ActionKind::Allow {
        warnings.push(
            "Allow only skips NetQmon blocks; it does not bypass the upstream firewall or limits."
                .to_owned(),
        );
    }
    let client_total = netqmon_protocol::policy::is_client_total_spec(&spec);
    let client_internet_limit = spec.network.scope == "internet"
        && spec.action.kind == super::model::ActionKind::Limit
        && !spec.selectors.clients.is_empty()
        && spec.selectors.applications.is_empty()
        && spec.selectors.categories.is_empty();
    if (client_total || client_internet_limit) && known.gateway_exists {
        let (agent_connected, capabilities) = state
            .policy_service
            .gateway_capabilities(&spec.gateway_id)
            .map_err(|error| format!("{error:?}"))?;
        match (client_total, capabilities.client_total_limit.as_str(), capabilities.client_limit.as_str()) {
            (true, "unsupported", _) => warnings.push(
                "This Agent reports that client-total limits are unsupported; an enabled policy cannot currently be applied.".to_owned(),
            ),
            (true, "unknown", _) => warnings.push(
                "This Agent has not reported client-total limit support; verify the execution status after applying the policy.".to_owned(),
            ),
            (false, total, "unsupported") if agent_connected && total != "unknown" => warnings.push(
                "This Agent reports that Internet-scoped client limits are unsupported; an enabled policy cannot currently be applied.".to_owned(),
            ),
            _ => {}
        }
    }
    if !spec.selectors.clients.is_empty()
        && spec.selectors.applications.is_empty()
        && spec.selectors.categories.is_empty()
        && spec.selectors.min_application_confidence.to_bits() != 0.8_f64.to_bits()
    {
        warnings
            .push("min_application_confidence is ignored for client-only selectors.".to_owned());
    }
    Ok((spec, errors, warnings, app_categories))
}

#[allow(clippy::result_large_err)]
async fn require_session(
    state: &CollectorState,
    headers: &HeaderMap,
) -> Result<netqmon_storage::SessionRecord, Response> {
    let Some(token) = crate::bearer_token(headers).map(str::to_owned) else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a valid admin session is required",
            None,
        ));
    };
    let worker_state = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        worker_state
            .query()
            .storage
            .session(&crate::hash_token(&token), crate::unix_time_ms())
    })
    .await;
    match result {
        Ok(Ok(Some(session))) => Ok(session),
        Ok(Ok(None)) => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "a valid admin session is required",
            None,
        )),
        Ok(Err(error)) => {
            tracing::error!(%error, "policy session verification failed");
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy_store_unavailable",
                "session verification is temporarily unavailable",
                None,
            ))
        }
        Err(error) => {
            tracing::error!(%error, "policy session worker failed");
            Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy_store_unavailable",
                "session verification is temporarily unavailable",
                None,
            ))
        }
    }
}

#[allow(clippy::result_large_err)]
fn parse_body<T: DeserializeOwned>(body: Result<Bytes, BytesRejection>) -> Result<T, Response> {
    let body = body.map_err(|error| {
        let status = error.status();
        let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
            "policy_too_large"
        } else {
            "invalid_spec"
        };
        api_error(status, code, "request body could not be read", None)
    })?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "policy_too_large",
            "request body exceeds 64 KiB",
            None,
        ));
    }
    serde_json::from_slice(&body).map_err(|error| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_spec",
            format!("request body must be valid JSON: {error}"),
            None,
        )
    })
}

#[allow(clippy::result_large_err)]
fn parse_if_match(headers: &HeaderMap) -> Result<u64, Response> {
    let Some(value) = headers.get("if-match") else {
        return Err(api_error(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match must contain the current gateway revision",
            None,
        ));
    };
    let value = value.to_str().unwrap_or_default();
    let Some(value) = value
        .strip_prefix("\"rev:")
        .and_then(|value| value.strip_suffix('"'))
    else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_if_match",
            "If-Match must use the format \"rev:<revision>\"",
            None,
        ));
    };
    value.parse().map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            "invalid_if_match",
            "If-Match revision must be a non-negative integer",
            None,
        )
    })
}

#[allow(clippy::result_large_err)]
fn parse_policy_version(headers: &HeaderMap) -> Result<u64, Response> {
    let Some(value) = headers.get("x-expected-policy-version") else {
        return Err(api_error(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "X-Expected-Policy-Version is required",
            None,
        ));
    };
    value
        .to_str()
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid_policy_version",
                "X-Expected-Policy-Version must be a positive integer",
                None,
            )
        })
}

#[allow(clippy::result_large_err)]
fn parse_page(page: Option<u32>, page_size: Option<u32>) -> Result<(u32, u32), Response> {
    let page = page.unwrap_or(1);
    let page_size = page_size.unwrap_or(DEFAULT_PAGE_SIZE);
    if page == 0 || page_size == 0 || page_size > MAX_PAGE_SIZE {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "page must be positive and page_size must be between 1 and 100",
            None,
        ));
    }
    Ok((page, page_size))
}

fn mutation_response(
    state: &CollectorState,
    result: Result<MutationResult, PolicyFailure>,
    status: StatusCode,
    warnings: &[String],
) -> Response {
    match result {
        Ok(result) => {
            publish_mutation(state, &result);
            success(
                status,
                json!({
                    "policy": result.policy,
                    "desired_revision": result.revision,
                    "changed": result.changed,
                    "warnings": warnings,
                }),
            )
        }
        Err(error) => failure(error),
    }
}

fn publish_mutation(state: &CollectorState, result: &MutationResult) {
    if result.changed {
        crate::policy::push::schedule_refresh(
            std::sync::Arc::clone(&state.policy_service),
            state.policy_hub.clone(),
            result.gateway_id.clone(),
        );
    }
}

fn validation_failure(errors: &[ValidationIssue]) -> Response {
    let first_code = errors
        .iter()
        .find(|error| error.code != "invalid_spec")
        .map_or("invalid_spec", |error| error.code.as_str());
    let status = match first_code {
        "not_found" => StatusCode::NOT_FOUND,
        "unsupported_selector" => StatusCode::UNPROCESSABLE_ENTITY,
        _ => StatusCode::BAD_REQUEST,
    };
    api_error(
        status,
        first_code,
        "policy specification is invalid",
        Some(json!({ "errors": errors })),
    )
}

fn failure(error: PolicyFailure) -> Response {
    match error {
        PolicyFailure::NotFound => api_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "policy was not found",
            None,
        ),
        PolicyFailure::RevisionConflict { current_revision } => api_error(
            StatusCode::CONFLICT,
            "revision_conflict",
            "gateway policy revision has changed",
            Some(json!({ "current_revision": current_revision })),
        ),
        PolicyFailure::VersionConflict {
            current_revision,
            current_version,
        } => api_error(
            StatusCode::CONFLICT,
            "revision_conflict",
            "policy was changed by another editor",
            Some(
                json!({ "current_revision": current_revision, "current_policy_version": current_version }),
            ),
        ),
        PolicyFailure::LimitOverlapUnsupported => api_error(
            StatusCode::CONFLICT,
            "limit_overlap_unsupported",
            "application-level limits must not overlap for the same client",
            None,
        ),
        PolicyFailure::PolicyLimitExceeded => api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "policy_limit_exceeded",
            "gateway has reached its 256 policy limit",
            None,
        ),
        PolicyFailure::PolicyTooLarge => api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "policy_too_large",
            "normalized policy exceeds 8 KiB",
            None,
        ),
        PolicyFailure::PolicyBundleTooLarge => api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "policy_bundle_too_large",
            "gateway policy bundle exceeds the 768 KiB limit",
            None,
        ),
        PolicyFailure::ScheduleComplexityExceeded => api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "schedule_complexity_exceeded",
            "gateway schedule projection is too complex",
            None,
        ),
        PolicyFailure::Invalid { code, message } => {
            api_error(StatusCode::BAD_REQUEST, code, message, None)
        }
        PolicyFailure::Store(error) => {
            tracing::error!(%error, "policy database operation failed");
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy_store_unavailable",
                "policy storage is temporarily unavailable",
                None,
            )
        }
    }
}

fn success<T: serde::Serialize>(status: StatusCode, data: T) -> Response {
    (
        status,
        Json(json!({ "schema_version": SCHEMA_VERSION, "data": data })),
    )
        .into_response()
}

fn api_error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    details: Option<Value>,
) -> Response {
    let mut error = json!({ "code": code, "message": message.into() });
    if let Some(details) = details {
        error["details"] = details;
    }
    (
        status,
        Json(json!({ "schema_version": SCHEMA_VERSION, "error": error })),
    )
        .into_response()
}

fn store_unavailable() -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "policy_store_unavailable",
        "policy storage is temporarily unavailable",
        None,
    )
}

#[derive(Debug)]
enum PolicyLookupError {
    Storage(String),
    Busy,
}

impl From<String> for PolicyLookupError {
    fn from(error: String) -> Self {
        Self::Storage(error)
    }
}

impl From<netqmon_storage::query::QueryError> for PolicyLookupError {
    fn from(error: netqmon_storage::query::QueryError) -> Self {
        match error {
            netqmon_storage::query::QueryError::Busy => Self::Busy,
            error => Self::Storage(error.to_string()),
        }
    }
}

fn policy_lookup_failure(error: PolicyLookupError) -> Response {
    match error {
        PolicyLookupError::Storage(error) => {
            tracing::error!(%error, "policy lookup failed");
            store_unavailable()
        }
        PolicyLookupError::Busy => crate::query_api::store::with_retry_after(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "query_busy",
            "traffic query executor is busy",
            None,
        )),
    }
}
