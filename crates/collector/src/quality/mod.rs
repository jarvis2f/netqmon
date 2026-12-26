mod api;
mod attribution;
mod config;
mod congestion;
#[cfg(test)]
mod gate_tests;
mod ingest;
#[cfg(test)]
mod tests;

use crate::{CollectorState, unix_time_ms};
pub(crate) use api::router;
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use config::effective_config;
pub(crate) use config::sync;
pub(crate) use ingest::ingest;
use netqmon_storage::quality::QualityStore;
use prost::Message;
use serde_json::json;
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const MIME: &str = "application/x-protobuf";

pub(crate) struct QualityService {
    pub(crate) database_path: Option<std::path::PathBuf>,
    store: Mutex<Option<QualityStore>>,
    grants: Mutex<std::collections::VecDeque<config::Grant>>,
    ingest: Arc<Semaphore>,
    control: Arc<Semaphore>,
    queries: Arc<Semaphore>,
    attribution: std::sync::OnceLock<Arc<crate::sample_ingest::QualityAttributionHandoff>>,
    rate: Mutex<(Instant, u32)>,
}

impl QualityService {
    pub(crate) fn open(path: &Path) -> Arc<Self> {
        let store = QualityStore::open(path)
            .and_then(|store| {
                config::init(store.connection())?;
                attribution::init(store.connection())?;
                congestion::init(store.connection())?;
                Ok(store)
            })
            .map_err(|e| tracing::warn!(%e,"network quality unavailable"))
            .ok();
        Arc::new(Self {
            database_path: store
                .as_ref()
                .and_then(|db| db.connection().path())
                .filter(|name| !name.is_empty() && *name != ":memory:")
                .map(std::path::PathBuf::from),
            store: Mutex::new(store),
            grants: Mutex::default(),
            ingest: Arc::new(Semaphore::new(2)),
            control: Arc::new(Semaphore::new(2)),
            queries: Arc::new(Semaphore::new(6)),
            attribution: std::sync::OnceLock::new(),
            rate: Mutex::new((Instant::now(), 0)),
        })
    }
    fn admit(&self) -> bool {
        let Ok(mut rate) = self.rate.lock() else {
            return false;
        };
        if rate.0.elapsed() >= Duration::from_secs(1) {
            *rate = (Instant::now(), 0);
        }
        if rate.1 >= 10 {
            return false;
        }
        rate.1 += 1;
        true
    }

    pub(crate) fn with_store_mut<R>(&self, f: impl FnOnce(&mut QualityStore) -> R) -> Option<R> {
        let mut slot = self.store.lock().ok()?;
        let store = slot.as_mut()?;
        Some(f(store))
    }
}

pub(crate) fn spawn(state: CollectorState) {
    let service = Arc::downgrade(&state.quality);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Some(q) = service.upgrade() else {
                break;
            };
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(mut slot) = q.store.lock() {
                    if let Some(store) = slot.as_mut() {
                        if let Err(e) = store.maintain(unix_time_ms()) {
                            tracing::warn!(%e,"quality maintenance failed");
                        }
                    }
                }
            })
            .await;
        }
    });
    attribution::spawn(state.clone());
    congestion::spawn(state);
}

fn gateway(state: &CollectorState) -> Option<String> {
    state
        .gateway_auth
        .read()
        .ok()?
        .as_ref()
        .map(|g| g.gateway_id.clone())
}

fn failure(code: StatusCode, reason: &str) -> Response {
    (code, Json(json!({"error":reason,"code":reason}))).into_response()
}
fn pressure() -> Response {
    let mut response = failure(StatusCode::SERVICE_UNAVAILABLE, "storage_pressure");
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("30"),
    );
    response
}
fn unavailable() -> Response {
    failure(StatusCode::SERVICE_UNAVAILABLE, "quality_unavailable")
}
fn invalid() -> Response {
    failure(StatusCode::BAD_REQUEST, "invalid_quality_request")
}
fn forbidden() -> Response {
    failure(StatusCode::FORBIDDEN, "quality_pro_required")
}
fn wire(message: &impl Message) -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, MIME)],
        message.encode_to_vec(),
    )
        .into_response()
}
fn accepts(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(MIME))
        })
}
