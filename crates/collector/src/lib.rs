mod auth;
mod batch_classify;
mod behavior;
mod classification_cache;
mod classifier;
mod cloud_reporting;
pub mod demo;
mod device_identification;
mod dpi;
mod endpoint_caches;
mod flow_scope;
mod http_ingest;
mod icons;
pub mod insights;
mod license;
#[cfg(feature = "memory-sim")]
#[doc(hidden)]
pub mod memprobe;
mod policy;
mod quality;
mod query_api;
mod realtime;
mod recognition_diagnostics;
mod sample_ingest;
mod ui;
use batch_classify::*;
use endpoint_caches::*;
use http_ingest::*;
use sample_ingest::*;

pub use demo::demo_mode;

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::env;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, FromRef, FromRequestParts, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use classification_cache::{ClassificationCache, ClassificationKey};
use classifier::{ClassificationInput, ClassificationResult, ClassifierHandle, DpiEvidence};
use futures_util::{FutureExt, stream};
use getrandom::fill;
use netqmon_classifier_client::RuleContext;
#[cfg(test)]
use netqmon_geo::DisabledGeoProvider;
use netqmon_geo::{DEFAULT_GEO_DIRECTORY, GeoProvider, LocalDbProvider};
use netqmon_protocol::policy::{FlowCommandOperation, POLICY_WIRE_VERSION, PolicyWireFrame};
use netqmon_protocol::v1::Direction;
use netqmon_protocol::v1::probe_request::Target as ProbeTarget;
use netqmon_protocol::v1::probe_result::Outcome as ProbeOutcome;
use netqmon_protocol::v1::{
    EnrollRequest, EnrollResponse, FaviconProbe, FlowLifecycle, FlowScope, ProbeRequest,
    TelemetryBatch, TelemetryResponse,
};
use netqmon_protocol::{
    ContentEncoding, DecodeError, PROTOCOL_VERSION, decode_telemetry_batch, validate_batch_metadata,
};
use netqmon_storage::engine::GatewayId;
use netqmon_storage::{
    ClickHouseConfig, ClickHouseStorage, DEFAULT_DATABASE_PATH, FlowAttribution,
    PersistDisposition, RecentDomainLookup, SqliteStorage, Storage, StorageError,
};
use policy::PolicyHub;
use prost::Message;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::icons::{IconCacheConfig, IconService};
use crate::policy::PolicyService;
use crate::realtime::{RealtimeEngine, RealtimeEvent, RealtimeSnapshot};
use device_identification::{DeviceIdentifier, refresh_mac_dataset};

pub(crate) mod geo_updater;

const DEFAULT_PUBLIC_ADDR: &str = "0.0.0.0:8090";
const DEFAULT_INTERNAL_ADDR: &str = "127.0.0.1:8091";
const DEFAULT_UI_ADDR: &str = "0.0.0.0:3000";
const DEFAULT_CLASSIFIER_SOCKET: &str = "/run/netqmon/classifierd.sock";
const STORAGE_BACKEND_ENV: &str = "NETQMON_STORAGE_BACKEND";
const STORAGE_BACKEND_LOCAL: &str = "local";
const STORAGE_BACKEND_CLICKHOUSE: &str = "clickhouse";
const DEFAULT_STORAGE_BACKEND: &str = STORAGE_BACKEND_LOCAL;
const TRAFFIC_DATA_DIR_ENV: &str = "NETQMON_TRAFFIC_DATA_DIR";
const DEFAULT_MAC_DATASET_FILENAME: &str = "mac-prefixes.json";
const DEFAULT_MAC_DATASET_SOURCE_URL: &str = "https://standards-oui.ieee.org/oui/oui.txt,https://standards-oui.ieee.org/oui28/mam.txt,https://standards-oui.ieee.org/oui36/oui36.txt";
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_FLOWS_PER_BATCH: usize = 10_000;
const MAX_DISCOVERY_OBSERVATIONS_PER_BATCH: usize = 10_000;
const MAX_PROBE_RESULTS_PER_BATCH: usize = 64;
const MAX_HASHES_PER_FAVICON_RESULT: usize = 8;
const MIN_UNAMBIGUOUS_SIGNATURE_CONFIDENCE: f64 = 0.80;
const GATEWAY_REPLACEMENT_STALE_AFTER_MS: u64 = 5 * 60 * 1_000;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
fn trim_allocator() {
    unsafe extern "C" {
        fn malloc_trim(pad: usize) -> i32;
    }
    // SAFETY: malloc_trim is a thread-safe glibc API that only releases unused
    // allocator pages; it never invalidates live allocations.
    unsafe {
        malloc_trim(0);
    }
}

/// Fix glibc allocator thresholds for C FFI allocations (such as bundled
/// `libsqlite3` and `libndpi`).
///
/// Rust allocations use the global `MiMalloc` allocator (configured via
/// `MIMALLOC_*` in the container entrypoint); glibc still serves C library
/// buffers. Pinning the mmap threshold to 128 KiB, lowering the trim threshold
/// and capping arena count keeps transient C buffers from lingering in arenas.
/// Must run before worker threads start allocating.
///
/// Set `NETQMON_DISABLE_ALLOCATOR_TUNING=1` to keep the platform defaults.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
pub fn tune_allocator() {
    unsafe extern "C" {
        fn mallopt(param: i32, value: i32) -> i32;
    }
    const M_TRIM_THRESHOLD: i32 = -1;
    const M_MMAP_THRESHOLD: i32 = -3;
    const M_ARENA_MAX: i32 = -8;
    const MMAP_THRESHOLD_BYTES: i32 = 128 * 1024;
    const TRIM_THRESHOLD_BYTES: i32 = 4 * 1024 * 1024;
    const ARENA_MAX: i32 = 2;
    if std::env::var_os("NETQMON_DISABLE_ALLOCATOR_TUNING").is_some() {
        return;
    }
    // SAFETY: mallopt only adjusts glibc allocator tuning for this process and
    // is safe to call before the runtime starts.
    unsafe {
        let _ = mallopt(M_MMAP_THRESHOLD, MMAP_THRESHOLD_BYTES);
        let _ = mallopt(M_TRIM_THRESHOLD, TRIM_THRESHOLD_BYTES);
        let _ = mallopt(M_ARENA_MAX, ARENA_MAX);
    }
}

/// Allocator tuning is a no-op outside glibc.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn tune_allocator() {}

/// glibc heap composition, for the periodic memory log.
#[derive(Clone, Copy, Debug)]
pub struct HeapStats {
    /// Bytes currently allocated by the application.
    pub in_use: u64,
    /// Bytes held in allocator free lists (not returned to the OS).
    pub free: u64,
    /// Total non-mmap'd arena bytes.
    pub arena: u64,
    /// Bytes in mmap'd segments.
    pub mapped: u64,
    /// Bytes the allocator considers trimmable.
    pub keep: u64,
}

/// Read glibc heap statistics, if this build links glibc.
#[must_use]
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
pub fn heap_stats() -> Option<HeapStats> {
    #[repr(C)]
    #[derive(Default)]
    struct MallInfo2 {
        arena: usize,
        ordblks: usize,
        smblks: usize,
        hblks: usize,
        hblkhd: usize,
        usmblks: usize,
        fsmblks: usize,
        uordblks: usize,
        fordblks: usize,
        keepcost: usize,
    }
    unsafe extern "C" {
        fn mallinfo2() -> MallInfo2;
    }
    // SAFETY: mallinfo2 reads allocator bookkeeping under the allocator lock.
    let info = unsafe { mallinfo2() };
    Some(HeapStats {
        in_use: info.uordblks as u64,
        free: info.fordblks as u64,
        arena: info.arena as u64,
        mapped: info.hblkhd as u64,
        keep: info.keepcost as u64,
    })
}

/// Heap statistics are unavailable outside glibc.
#[must_use]
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn heap_stats() -> Option<HeapStats> {
    None
}

/// Resident set size of this process in bytes, or `None` where `/proc` is not
/// available (non-Linux development hosts).
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

const ROLLUP_INTERVAL: Duration = Duration::from_secs(60);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaintenanceKind {
    Rollup,
    Retention,
}

#[derive(Debug, PartialEq, Eq)]
enum CompactionOutcome {
    NotApplicable,
    NotDue,
    Completed,
    RetryNextTick,
}

#[derive(Debug, PartialEq, Eq)]
struct DnsPruneBatch {
    deleted: usize,
    progress: DnsPruneProgress,
}

#[derive(Debug, PartialEq, Eq)]
enum DnsPruneProgress {
    Complete,
    MorePending,
}

pub(crate) struct TrafficRetentionFailure {
    pub(crate) error: std::io::Error,
    pub(crate) post_commit: bool,
}

const COMPACTION_INTERVAL_MS: u64 = 5 * 60 * 1000;
const RETENTION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAC_DATASET_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(not(test))]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const REQUEST_TIMEOUT: Duration = Duration::from_millis(25);
const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn dns_prune_batch_rows() -> usize {
    std::env::var("NETQMON_DNS_PRUNE_BATCH_ROWS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(2_000)
}

fn sqlite_wal_truncate_threshold_bytes() -> u64 {
    match std::env::var("NETQMON_SQLITE_WAL_TRUNCATE_BYTES") {
        Ok(value) => match value.parse::<u64>() {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::warn!(
                    variable = "NETQMON_SQLITE_WAL_TRUNCATE_BYTES",
                    "invalid SQLite WAL truncate threshold; checkpoint policy disabled"
                );
                0
            }
        },
        Err(_) => 8 * 1024 * 1024,
    }
}

const GEO_DATABASE_WARNING: &str = "Geo database warning";

/// Starts both Collector listeners using `NETQMON_COLLECTOR_*` environment
/// variables.
///
/// # Errors
///
/// Returns an error for missing or invalid configuration, listener binding
/// failures, or serving failures.
pub async fn run_from_env() -> Result<(), Box<dyn Error>> {
    if demo::demo_mode() {
        return run_demo_from_env().await;
    }
    let config = CollectorConfig::from_env()?;
    let storage = open_configured_storage(&config)?;
    let dpi_enabled = dpi_enabled_from_env()?;
    let flow_sample_matching_enabled = flow_sample_matching_enabled_from_env(dpi_enabled)?;
    if dpi_enabled && !dpi::native_available() {
        return Err(ConfigError("DPI enabled but nDPI 4.14 is unavailable; install libndpi and rebuild or set NETQMON_DPI_ENABLED=false".into()).into());
    }
    let classifier =
        ClassifierHandle::connect(config.classifier_socket.clone()).map_err(ConfigError)?;
    tracing::info!(
        socket = %config.classifier_socket.display(),
        "classifier IPC configured; telemetry ingest will retry while it reconnects"
    );
    let geo_load = LocalDbProvider::load(&config.geo_directory);
    let geo_enabled = geo_load.provider.is_enabled();
    for warning in &geo_load.warnings {
        tracing::warn!(enabled = geo_enabled, warning, "{GEO_DATABASE_WARNING}");
    }
    tracing::info!(
        enabled = geo_enabled,
        directory = %config.geo_directory.display(),
        "Geo enrichment configured"
    );
    let policy_service =
        Arc::new(PolicyService::open_from_env().map_err(|error| {
            ConfigError(format!("failed to initialize policy storage: {error}"))
        })?);

    let mut state = initialize_collector_state(
        &config,
        storage,
        classifier.clone(),
        Arc::new(geo_load.provider),
        DeviceIdentifier::load(&config.mac_dataset_path),
        policy_service,
        flow_sample_matching_enabled,
    )?;
    state.license.ensure_identity().map_err(ConfigError)?;

    let (public_listener, internal_listener) = bind_listeners(&config).await?;
    let ui_listener = match &config.ui_listener {
        Some((addr, secret)) => {
            let listener = TcpListener::bind(addr).await.map_err(|error| {
                ConfigError(format!("failed to bind UI listener at {addr}: {error}"))
            })?;
            Some((listener, Arc::clone(secret)))
        }
        None => None,
    };
    if let Some((listener, _)) = &ui_listener {
        tracing::info!(address = %listener.local_addr()?, directory = %config.ui_dist_dir.display(), "UI listener started");
    }

    spawn_realtime_publisher(&state);
    spawn_endpoint_evidence_maintenance(&state);
    spawn_maintenance(state.clone(), ROLLUP_INTERVAL, MaintenanceKind::Rollup);
    spawn_maintenance(
        state.clone(),
        RETENTION_INTERVAL,
        MaintenanceKind::Retention,
    );
    spawn_dns_expiry_maintenance(state.clone());
    spawn_mac_dataset_updates(
        state.clone(),
        config.mac_dataset_path.clone(),
        config.mac_dataset_source_url.clone(),
        MAC_DATASET_UPDATE_INTERVAL,
    );
    quality::spawn(state.clone());
    license::spawn(Arc::clone(&state.license));
    cloud_reporting::spawn(state.clone());
    spawn_classifier_probe(classifier, Arc::clone(&state.license));
    policy::push::spawn_schedule_refresh(
        Arc::clone(&state.policy_service),
        state.policy_hub.clone(),
    );

    tracing::info!(address = %config.public_addr, "public ingestion listener started");
    tracing::info!(address = %config.internal_addr, "internal listener started");

    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (cache, runtime) =
        behavior::start_with_history(behavior::BehaviorConfig::from_env(), state.clone());
    state.behavior_cache = cache;
    let behavior = runtime.map(|(handoff, worker)| {
        state.lock().behavior = Some(handoff);
        worker
    });
    let cancellation = behavior.as_ref().map(|worker| worker.cancel.clone());
    let shutdown = async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        if let Some(token) = cancellation {
            token.cancel();
        }
    }
    .shared();

    let serving = async {
        let public = axum::serve(public_listener, public_router(state.clone()))
            .with_graceful_shutdown(shutdown.clone());
        let internal_app = internal_router(state.clone());
        let internal = axum::serve(internal_listener, internal_app.clone())
            .with_graceful_shutdown(shutdown.clone());
        if let Some((listener, secret)) = ui_listener {
            let ui = axum::serve(
                listener,
                ui::listener::router(&config.ui_dist_dir, state, secret, internal_app),
            )
            .with_graceful_shutdown(shutdown.clone());
            tokio::try_join!(public, internal, ui).map(|_| ())
        } else {
            tokio::try_join!(public, internal).map(|_| ())
        }
    };
    tokio::pin!(serving);
    let result = tokio::select! {
        result = &mut serving => result,
        () = shutdown.clone() => {
            tokio::time::timeout(Duration::from_secs(4), serving).await.unwrap_or(Ok(()))
        }
    };
    if let Some(worker) = behavior {
        worker.cancel.cancel();
        worker.task.await?;
        if let Some(persister) = worker.persister {
            persister.await?;
        }
    }
    result?;
    Ok(())
}

fn reset_sqlite_files(database_path: &Path) -> Result<(), ConfigError> {
    let db_str = database_path.as_os_str();
    for suffix in ["", "-wal", "-shm"] {
        let mut path_os = db_str.to_os_string();
        path_os.push(suffix);
        let path = PathBuf::from(path_os);
        if path.exists() {
            std::fs::remove_file(&path).map_err(|err| {
                ConfigError(format!(
                    "failed to reset demo SQLite file '{}': {err}",
                    path.display()
                ))
            })?;
        }
    }
    Ok(())
}

fn reset_demo_runtime_files(
    database_path: &Path,
    traffic_dir: &Path,
    quality_path: &Path,
) -> Result<(), ConfigError> {
    reset_sqlite_files(database_path)?;
    reset_sqlite_files(quality_path)?;
    if traffic_dir.exists() {
        std::fs::remove_dir_all(traffic_dir).map_err(|err| {
            ConfigError(format!(
                "failed to reset demo traffic directory '{}': {err}",
                traffic_dir.display()
            ))
        })?;
    }
    Ok(())
}

async fn run_demo_from_env() -> Result<(), Box<dyn Error>> {
    tracing::info!("starting netqmon-collector in DEMO MODE (read-only, offline synthetic data)");
    let internal_addr = parse_addr_with(
        &mut |key| env::var_os(key),
        "NETQMON_COLLECTOR_INTERNAL_ADDR",
        DEFAULT_INTERNAL_ADDR,
    )?;
    if !internal_addr.ip().is_loopback() {
        return Err(ConfigError(
            "NETQMON_COLLECTOR_INTERNAL_ADDR must use a loopback address".to_owned(),
        )
        .into());
    }
    let ui_raw = env::var("NETQMON_UI_ADDR").unwrap_or_else(|_| DEFAULT_UI_ADDR.to_owned());
    let ui_addr =
        if ui_raw.trim().is_empty()
            || ["off", "disabled", "false"]
                .iter()
                .any(|v| ui_raw.trim().eq_ignore_ascii_case(v))
        {
            None
        } else {
            Some(ui_raw.parse::<SocketAddr>().map_err(|error| {
                ConfigError(format!("invalid NETQMON_UI_ADDR={ui_raw:?}: {error}"))
            })?)
        };
    let ui_dist_dir = env::var_os("NETQMON_UI_DIST_DIR")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("/app/ui"), PathBuf::from);

    let database_path = env::var_os("NETQMON_COLLECTOR_DATABASE_PATH")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_DATABASE_PATH), PathBuf::from);
    let traffic_dir = env::var_os(TRAFFIC_DATA_DIR_ENV)
        .filter(|value| !value.is_empty())
        .map_or_else(|| default_traffic_data_dir(&database_path), PathBuf::from);
    let _ = TrafficDirectory::validate(&traffic_dir, Some(&database_path))?;

    let mut community_db_os = database_path.as_os_str().to_os_string();
    community_db_os.push(".community");
    let community_database_path = PathBuf::from(community_db_os);
    let mut community_traffic_os = traffic_dir.as_os_str().to_os_string();
    community_traffic_os.push("-community");
    let community_traffic_dir = PathBuf::from(community_traffic_os);
    let _ = TrafficDirectory::validate(&community_traffic_dir, Some(&community_database_path))?;

    let quality_path = database_path.with_file_name("quality.sqlite3");
    let community_quality_path = database_path.with_file_name("quality.community.sqlite3");

    // Always start Demo Mode with fresh runtime files so no prior state leaks or goes stale.
    reset_demo_runtime_files(&database_path, &traffic_dir, &quality_path)?;
    reset_demo_runtime_files(
        &community_database_path,
        &community_traffic_dir,
        &community_quality_path,
    )?;

    let geo_directory = env::var_os("NETQMON_COLLECTOR_GEO_DIR")
        .filter(|value| !value.is_empty())
        .map_or_else(|| default_geo_directory(&database_path), PathBuf::from);
    let geo_provider: Arc<dyn GeoProvider> = Arc::new(demo::geo::DemoGeoProvider::new());
    // Demo serves no remote icon traffic, so the icon cache stays in memory.
    let icon_cache_config = IconCacheConfig::default();

    let build_edition_state = |db_path: &Path,
                               t_dir: &Path,
                               q_path: &Path,
                               edition: demo::DemoEdition|
     -> Result<CollectorState, Box<dyn Error>> {
        let sqlite = open_sqlite_for_collector(db_path)?;
        let mut state = CollectorState::with_geo_provider(
            "demo-token",
            Storage::sqlite(sqlite),
            ClassifierHandle::for_demo(),
            Arc::clone(&geo_provider),
            geo_directory.clone(),
            DeviceIdentifier::load(Path::new("/disabled/mac-prefixes.json")),
            icon_cache_config.clone(),
            Arc::new(PolicyService::open_in_memory().map_err(ConfigError)?),
            false,
        )
        .map_err(|err| ConfigError(format!("failed to initialize demo collector state: {err}")))?
        .with_traffic_store(t_dir)?;
        state.quality = quality::QualityService::open(q_path);
        if let Ok(mut guard) = state.gateway_auth.write() {
            *guard = Some(GatewayCredential {
                gateway_id: demo::seed::DEMO_GATEWAY_ID.to_owned(),
                agent_token_hash: [0u8; 32],
            });
        }
        if edition == demo::DemoEdition::Pro {
            state.license.enable_demo_pro_quality();
        }
        Ok(state)
    };

    let mut pro_state = build_edition_state(
        &database_path,
        &traffic_dir,
        &quality_path,
        demo::DemoEdition::Pro,
    )?;
    let mut community_state = build_edition_state(
        &community_database_path,
        &community_traffic_dir,
        &community_quality_path,
        demo::DemoEdition::Community,
    )?;

    let seed_now = unix_time_ms();
    let next_sequence = demo::seed::seed_demo_storage(&pro_state, seed_now, demo::DemoEdition::Pro)
        .map_err(ConfigError)?;
    let _ = demo::seed::seed_demo_storage(&community_state, seed_now, demo::DemoEdition::Community)
        .map_err(ConfigError)?;
    let next_quality_sequence =
        demo::quality::seed_demo_quality(&pro_state, seed_now, demo::DemoEdition::Pro)
            .map_err(ConfigError)?;
    let _ =
        demo::quality::seed_demo_quality(&community_state, seed_now, demo::DemoEdition::Community)
            .map_err(ConfigError)?;
    let comparison = demo::seed::compute_comparison_summary(&pro_state, &community_state, seed_now);
    tracing::info!(
        pro_recognized_pct = comparison.pro_recognized_pct,
        community_recognized_pct = comparison.community_recognized_pct,
        pro_apps = comparison.pro_app_count,
        community_apps = comparison.community_app_count,
        "Demo Pro vs Community comparison metrics ready"
    );

    pro_state.demo_provider = Some(demo::DemoRealtimeProvider::start_for_edition(
        &pro_state,
        demo::DemoEdition::Pro,
    ));
    community_state.demo_provider = Some(demo::DemoRealtimeProvider::start_for_edition(
        &community_state,
        demo::DemoEdition::Community,
    ));
    demo::policies::initialize(&pro_state).map_err(ConfigError)?;
    demo::policies::initialize(&community_state).map_err(ConfigError)?;
    demo::behaviors::install(&mut pro_state).map_err(ConfigError)?;
    demo::behaviors::install(&mut community_state).map_err(ConfigError)?;
    // Run the same storage maintenance cadence as production: retention and
    // archive compaction every minute (compaction due every 5 minutes) plus
    // DNS expiry, so Parquet parts stay bounded and old history is reclaimed.
    for state in [&pro_state, &community_state] {
        http_ingest::spawn_maintenance(
            state.clone(),
            Duration::from_secs(60),
            MaintenanceKind::Rollup,
        );
        http_ingest::spawn_dns_expiry_maintenance(state.clone());
    }
    demo::seed::spawn_demo_dual_ingestion_task(
        pro_state.clone(),
        community_state.clone(),
        next_sequence,
    );
    demo::quality::spawn_demo_quality_task(
        pro_state.clone(),
        community_state.clone(),
        next_quality_sequence,
    );

    let internal_listener = TcpListener::bind(internal_addr).await?;
    let ui_listener = match ui_addr {
        Some(addr) => {
            let listener = TcpListener::bind(addr).await.map_err(|error| {
                ConfigError(format!(
                    "failed to bind Demo UI listener at {addr}: {error}"
                ))
            })?;
            tracing::info!(
                address = %listener.local_addr()?,
                directory = %ui_dist_dir.display(),
                "Demo UI listener started"
            );
            Some(listener)
        }
        None => None,
    };
    tracing::info!(
        address = %internal_addr,
        "Demo internal API listener started (public ingestion listener :8090 is DISABLED)"
    );

    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown = async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    }
    .shared();

    let demo_secret: Arc<str> = Arc::from(
        env::var("NETQMON_SESSION_SECRET")
            .ok()
            .filter(|secret| secret.len() >= 32)
            .unwrap_or_else(|| random_hex(32).unwrap_or_else(|_| "0".repeat(64))),
    );
    let serving = async {
        let pro_internal = internal_router(pro_state.clone());
        let community_internal = internal_router(community_state);
        let internal = axum::serve(internal_listener, pro_internal.clone())
            .with_graceful_shutdown(shutdown.clone());
        if let Some(listener) = ui_listener {
            let ui = axum::serve(
                listener,
                ui::listener::router_for_demo(
                    &ui_dist_dir,
                    pro_state,
                    demo_secret,
                    pro_internal,
                    community_internal,
                    comparison,
                ),
            )
            .with_graceful_shutdown(shutdown.clone());
            tokio::try_join!(internal, ui).map(|_| ())
        } else {
            internal.await
        }
    };
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => result?,
        () = shutdown.clone() => {
            if let Ok(result) = tokio::time::timeout(Duration::from_secs(4), serving).await {
                result?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageBackendMode {
    Local,
    ClickHouse,
}

impl StorageBackendMode {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw {
            STORAGE_BACKEND_LOCAL => Ok(Self::Local),
            STORAGE_BACKEND_CLICKHOUSE => Ok(Self::ClickHouse),
            other => Err(ConfigError(format!(
                "invalid {STORAGE_BACKEND_ENV}={other:?}; expected '{STORAGE_BACKEND_LOCAL}' (default) or '{STORAGE_BACKEND_CLICKHOUSE}'"
            ))),
        }
    }
}

#[derive(Clone)]
struct CollectorConfig {
    public_addr: SocketAddr,
    internal_addr: SocketAddr,
    ui_listener: Option<(SocketAddr, Arc<str>)>,
    ui_dist_dir: PathBuf,
    enrollment_token: String,
    database_path: PathBuf,
    storage_backend: StorageBackendMode,
    traffic_data_dir: Option<PathBuf>,
    clickhouse_config: ClickHouseConfig,
    classifier_socket: PathBuf,
    geo_directory: PathBuf,
    mac_dataset_path: PathBuf,
    mac_dataset_source_url: String,
    icon_cache_config: IconCacheConfig,
}

impl CollectorConfig {
    fn from_env() -> Result<Self, ConfigError> {
        Self::from_env_with(|key| env::var_os(key))
    }

    fn from_env_with<F>(mut get_var: F) -> Result<Self, ConfigError>
    where
        F: FnMut(&str) -> Option<std::ffi::OsString>,
    {
        let public_addr = parse_addr_with(
            &mut get_var,
            "NETQMON_COLLECTOR_PUBLIC_ADDR",
            DEFAULT_PUBLIC_ADDR,
        )?;
        let internal_addr = parse_addr_with(
            &mut get_var,
            "NETQMON_COLLECTOR_INTERNAL_ADDR",
            DEFAULT_INTERNAL_ADDR,
        )?;
        let ui_raw = get_var_string(&mut get_var, "NETQMON_UI_ADDR")
            .unwrap_or_else(|| DEFAULT_UI_ADDR.to_owned());
        let ui_addr = if ui_raw.trim().is_empty()
            || ["off", "disabled", "false"]
                .iter()
                .any(|v| ui_raw.trim().eq_ignore_ascii_case(v))
        {
            None
        } else {
            Some(ui_raw.parse::<SocketAddr>().map_err(|error| {
                ConfigError(format!("invalid NETQMON_UI_ADDR={ui_raw:?}: {error}"))
            })?)
        };
        let ui_dist_dir = get_var("NETQMON_UI_DIST_DIR")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("/app/ui"), PathBuf::from);
        let ui_listener = if let Some(addr) = ui_addr {
            let secret = get_var_string(&mut get_var, "NETQMON_SESSION_SECRET").ok_or_else(|| {
                ConfigError(
                    "NETQMON_SESSION_SECRET is required when UI listener is enabled (minimum 32 bytes)"
                        .to_owned(),
                )
            })?;
            if secret.len() < 32 {
                return Err(ConfigError(
                    "NETQMON_SESSION_SECRET must be at least 32 bytes when UI listener is enabled"
                        .to_owned(),
                ));
            }
            Some((addr, Arc::from(secret)))
        } else {
            None
        };
        if !internal_addr.ip().is_loopback() {
            return Err(ConfigError(
                "NETQMON_COLLECTOR_INTERNAL_ADDR must use a loopback address".to_owned(),
            ));
        }
        let enrollment_token = get_var_string(&mut get_var, "NETQMON_COLLECTOR_ENROLLMENT_TOKEN")
            .ok_or_else(|| {
            ConfigError("NETQMON_COLLECTOR_ENROLLMENT_TOKEN is required".to_owned())
        })?;
        if enrollment_token.is_empty() {
            return Err(ConfigError(
                "NETQMON_COLLECTOR_ENROLLMENT_TOKEN must not be empty".to_owned(),
            ));
        }
        let database_path = get_var("NETQMON_COLLECTOR_DATABASE_PATH")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_DATABASE_PATH), PathBuf::from);
        let storage_backend = get_var_string(&mut get_var, STORAGE_BACKEND_ENV)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_STORAGE_BACKEND.to_owned());
        let storage_backend = StorageBackendMode::parse(&storage_backend)?;
        let traffic_data_dir = get_var(TRAFFIC_DATA_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let clickhouse_url = get_var_string(&mut get_var, "NETQMON_CLICKHOUSE_URL")
            .unwrap_or_else(|| "http://127.0.0.1:8123".to_owned());
        let clickhouse_database = get_var_string(&mut get_var, "NETQMON_CLICKHOUSE_DATABASE")
            .unwrap_or_else(|| "default".to_owned());
        let clickhouse_user = get_var_string(&mut get_var, "NETQMON_CLICKHOUSE_USER");
        let clickhouse_password = get_var_string(&mut get_var, "NETQMON_CLICKHOUSE_PASSWORD");
        let clickhouse_config = ClickHouseConfig {
            url: clickhouse_url,
            database: clickhouse_database,
            user: clickhouse_user,
            password: clickhouse_password,
            timeout_ms: 5000,
        };
        let classifier_socket = get_var("NETQMON_CLASSIFIER_SOCKET")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from(DEFAULT_CLASSIFIER_SOCKET), PathBuf::from);
        let geo_directory = get_var("NETQMON_COLLECTOR_GEO_DIR")
            .filter(|value| !value.is_empty())
            .map_or_else(|| default_geo_directory(&database_path), PathBuf::from);
        let mac_dataset_path = get_var("NETQMON_COLLECTOR_MAC_DATASET_PATH")
            .filter(|value| !value.is_empty())
            .map_or_else(|| default_mac_dataset_path(&database_path), PathBuf::from);
        let mac_dataset_source_url =
            get_var_string(&mut get_var, "NETQMON_COLLECTOR_MAC_DATASET_SOURCE_URL")
                .unwrap_or_else(|| DEFAULT_MAC_DATASET_SOURCE_URL.to_owned());
        let icon_cache_config = IconCacheConfig::from_env_with(&mut get_var, &database_path);
        Ok(Self {
            public_addr,
            internal_addr,
            ui_listener,
            ui_dist_dir,
            enrollment_token,
            database_path,
            storage_backend,
            traffic_data_dir,
            clickhouse_config,
            classifier_socket,
            geo_directory,
            mac_dataset_path,
            mac_dataset_source_url,
            icon_cache_config,
        })
    }

    fn resolved_traffic_data_dir(&self) -> PathBuf {
        self.traffic_data_dir
            .clone()
            .unwrap_or_else(|| default_traffic_data_dir(&self.database_path))
    }
}

fn default_traffic_data_dir(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_owned();
    path.push(".traffic");
    PathBuf::from(path)
}

fn get_var_string<F>(get_var: &mut F, name: &str) -> Option<String>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    get_var(name).map(|value| value.to_string_lossy().into_owned())
}

pub(crate) fn default_geo_directory(database_path: &Path) -> PathBuf {
    if Path::new(DEFAULT_GEO_DIRECTORY).is_dir() || Path::new("/data").is_dir() {
        PathBuf::from(DEFAULT_GEO_DIRECTORY)
    } else if let Some(parent) = database_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        parent.join("geo")
    } else if Path::new("target").is_dir() {
        PathBuf::from("target/geo")
    } else {
        PathBuf::from("geo")
    }
}

fn default_mac_dataset_path(database_path: &Path) -> PathBuf {
    database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(
            || PathBuf::from(DEFAULT_MAC_DATASET_FILENAME),
            |parent| parent.join(DEFAULT_MAC_DATASET_FILENAME),
        )
}

fn parse_addr_with<F>(get_var: &mut F, name: &str, default: &str) -> Result<SocketAddr, ConfigError>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    get_var_string(get_var, name)
        .unwrap_or_else(|| default.to_owned())
        .parse()
        .map_err(|error| ConfigError(format!("invalid {name}: {error}")))
}

fn open_configured_storage(config: &CollectorConfig) -> Result<Storage, Box<dyn Error>> {
    let storage = match config.storage_backend {
        StorageBackendMode::ClickHouse => {
            if config.traffic_data_dir.is_some() {
                return Err(ConfigError(format!(
                    "{TRAFFIC_DATA_DIR_ENV} is only valid with NETQMON_STORAGE_BACKEND=local"
                ))
                .into());
            }
            tracing::info!(
                url = %config.clickhouse_config.url,
                database = %config.clickhouse_config.database,
                "connecting to ClickHouse backend"
            );
            let ch = ClickHouseStorage::open(config.clickhouse_config.clone())
                .map_err(|err| ConfigError(format!("failed to connect to ClickHouse: {err}")))?;
            Storage::clickhouse(ch)
        }
        StorageBackendMode::Local => {
            let traffic_dir = config.resolved_traffic_data_dir();
            TrafficDirectory::validate(&traffic_dir, Some(&config.database_path))?;
            Storage::sqlite(open_sqlite_for_collector(&config.database_path)?)
        }
    };
    Ok(storage)
}

fn initialize_collector_state(
    config: &CollectorConfig,
    storage: Storage,
    classifier: ClassifierHandle,
    geo_provider: Arc<dyn GeoProvider>,
    device_identifier: DeviceIdentifier,
    policy_service: Arc<PolicyService>,
    flow_sample_matching_enabled: bool,
) -> Result<CollectorState, Box<dyn Error>> {
    let state = CollectorState::with_geo_provider(
        &config.enrollment_token,
        storage,
        classifier,
        geo_provider,
        config.geo_directory.clone(),
        device_identifier,
        config.icon_cache_config.clone(),
        policy_service,
        flow_sample_matching_enabled,
    )
    .map_err(|err| ConfigError(format!("failed to initialize collector state: {err}")))?;

    let state = if config.storage_backend == StorageBackendMode::Local {
        let dir = config.resolved_traffic_data_dir();
        tracing::info!(
            control_plane_db = %config.database_path.display(),
            traffic_data_dir = %dir.display(),
            "initializing local traffic storage backend"
        );
        state.with_traffic_store(&dir)?
    } else {
        state
    };

    let mut state = state;
    let quality_path = std::env::var_os("NETQMON_QUALITY_DB_PATH").map_or_else(
        || config.database_path.with_file_name("quality.sqlite3"),
        PathBuf::from,
    );
    state.quality = quality::QualityService::open(&quality_path);
    Ok(state)
}

struct TrafficDirectory<'a>(&'a Path);

impl<'a> TrafficDirectory<'a> {
    fn validate(traffic_dir: &'a Path, database_path: Option<&Path>) -> Result<Self, ConfigError> {
        if Some(traffic_dir) == database_path {
            return Err(ConfigError(format!(
                "{TRAFFIC_DATA_DIR_ENV} ({}) must be a separate directory from NETQMON_COLLECTOR_DATABASE_PATH ({})",
                traffic_dir.display(),
                traffic_dir.display()
            )));
        }
        if traffic_dir.exists() && !traffic_dir.is_dir() {
            return Err(ConfigError(format!(
                "{TRAFFIC_DATA_DIR_ENV} ({}) exists and is not a directory",
                traffic_dir.display()
            )));
        }
        Ok(Self(traffic_dir))
    }
}

fn open_sqlite_for_collector(database_path: &Path) -> Result<SqliteStorage, ConfigError> {
    if let Some(parent) = database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| ConfigError(format!("failed to create SQLite directory: {err}")))?;
    }
    SqliteStorage::open_control_plane(database_path).map_err(|err| {
        tracing::error!(
            path = %database_path.display(),
            error = %err,
            "failed to open SQLite control-plane database"
        );
        ConfigError(format!(
            "failed to open SQLite control-plane database '{}': {err}",
            database_path.display()
        ))
    })
}

#[derive(Debug)]
struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for ConfigError {}

async fn bind_listeners(
    config: &CollectorConfig,
) -> Result<(TcpListener, TcpListener), std::io::Error> {
    let public = TcpListener::bind(config.public_addr).await?;
    let internal = TcpListener::bind(config.internal_addr).await?;
    Ok((public, internal))
}

#[derive(Clone, Debug, serde::Serialize, PartialEq, Eq)]
pub(crate) struct IngestRejection {
    pub(crate) code: &'static str,
    pub(crate) http_status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) env_var: Option<&'static str>,
    pub(crate) message: String,
    pub(crate) occurred_at: u64,
    pub(crate) consecutive_count: u64,
}

#[derive(Clone, Debug, serde::Serialize, PartialEq, Eq)]
pub(crate) struct CompactionErrorInfo {
    pub(crate) archive: &'static str,
    pub(crate) code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) env_var: Option<&'static str>,
    pub(crate) message: String,
    pub(crate) occurred_at: u64,
    pub(crate) consecutive_failures: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, PartialEq, Eq)]
pub(crate) struct ArchiveCompactionHealth {
    pub(crate) traffic_parts: usize,
    pub(crate) session_parts: usize,
    pub(crate) contrib_parts: usize,
    pub(crate) scan_parts_limit: usize,
    pub(crate) parts_pressure: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_compaction_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) last_error: Option<CompactionErrorInfo>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OperationalDiagnostics {
    pub(crate) last_ingest_rejection: Option<IngestRejection>,
    pub(crate) compaction: ArchiveCompactionHealth,
}

pub(crate) fn classify_capacity_exhausted_resource(
    message: &str,
) -> (Option<&'static str>, Option<&'static str>) {
    if message.contains("merge temporary space") {
        (
            Some("merge_temp_space"),
            Some("NETQMON_CONTRIB_TEMP_MAX_BYTES"),
        )
    } else if message.contains("hot contribution") {
        (Some("hot_contrib"), Some("NETQMON_HOT_CONTRIB_MAX_BYTES"))
    } else if message.contains("cold disk") {
        (Some("cold_disk"), Some("NETQMON_COLD_DISK_MAX_BYTES"))
    } else if message.contains("filesystem free space") {
        (Some("filesystem_free_space"), None)
    } else {
        (None, None)
    }
}

#[derive(Clone)]
struct CollectorState {
    quality: Arc<quality::QualityService>,
    enrollment_token_hash: [u8; 32],
    gateway_auth: Arc<RwLock<Option<GatewayCredential>>>,
    inner: Arc<Mutex<CollectorInner>>,
    processing: Arc<Mutex<ClassificationWriter>>,
    retention_lock: Arc<tokio::sync::Mutex<()>>,
    query_storage: Option<Arc<Mutex<Storage>>>,
    traffic_queries: Option<Arc<Mutex<query_api::store::StoreQueries>>>,
    session_storage_health: Option<Arc<RwLock<netqmon_storage::engine::SessionStorageHealth>>>,
    traffic_reopen_required: Option<Arc<std::sync::atomic::AtomicBool>>,
    operational_diagnostics: Arc<RwLock<OperationalDiagnostics>>,
    behavior_cache: behavior::BehaviorCacheHandle,
    query_classifier: ClassifierHandle,
    query_geo: Arc<RwLock<Arc<dyn GeoProvider>>>,
    device_identity_cache: Arc<RwLock<HashMap<i64, (String, Vec<u8>)>>>,
    last_compaction_ms: Arc<std::sync::atomic::AtomicU64>,
    icon_service: Arc<IconService>,
    sampling: Arc<dpi::SamplingService>,
    license: Arc<license::LicenseCoordinator>,
    demo_provider: Option<Arc<demo::DemoRealtimeProvider>>,
    policy_service: Arc<PolicyService>,
    policy_hub: PolicyHub,
    reporting: Arc<cloud_reporting::scheduler::CoordinatorSlot>,
    #[cfg(test)]
    _test_traffic_dir: Option<Arc<tempfile::TempDir>>,
}

impl CollectorState {
    pub(crate) fn is_demo(&self) -> bool {
        self.demo_provider.is_some()
    }
    #[cfg(test)]
    fn open(enrollment_token: &str, database_path: &Path) -> Result<Self, rusqlite::Error> {
        let storage = SqliteStorage::open_control_plane(database_path).map_err(|e| match e {
            StorageError::Sqlite(err) => err,
            _ => rusqlite::Error::InvalidQuery,
        })?;
        let state = Self::with_geo_provider(
            enrollment_token,
            Storage::sqlite(storage),
            ClassifierHandle::test_default(),
            Arc::new(DisabledGeoProvider),
            PathBuf::from(DEFAULT_GEO_DIRECTORY),
            DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
            IconCacheConfig::default(),
            Arc::new(
                PolicyService::open_in_memory().expect("in-memory test policy database must open"),
            ),
            false,
        )
        .map_err(|e| match e {
            StorageError::Sqlite(err) => err,
            _ => rusqlite::Error::InvalidQuery,
        })?;
        let state = state
            .with_traffic_store(&default_traffic_data_dir(database_path))
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(state)
    }

    #[cfg(test)]
    fn open_with_traffic_dir(
        enrollment_token: &str,
        database_path: &Path,
        traffic_dir: &Path,
    ) -> Result<Self, Box<dyn Error>> {
        let sqlite = open_sqlite_for_collector(database_path)?;
        let state = Self::with_geo_provider(
            enrollment_token,
            Storage::sqlite(sqlite),
            ClassifierHandle::test_default(),
            Arc::new(DisabledGeoProvider),
            PathBuf::from(DEFAULT_GEO_DIRECTORY),
            DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
            IconCacheConfig::default(),
            Arc::new(
                PolicyService::open_in_memory().expect("in-memory test policy database must open"),
            ),
            false,
        )?;
        state.with_traffic_store(traffic_dir)
    }

    #[cfg(test)]
    fn new(enrollment_token: &str) -> Self {
        Self::with_storage(
            enrollment_token,
            SqliteStorage::open_control_plane_in_memory()
                .expect("in-memory control-plane SQLite must open"),
            ClassifierHandle::test_default(),
        )
        .expect("in-memory control-plane SQLite must load")
    }

    #[cfg(test)]
    fn with_storage(
        enrollment_token: &str,
        storage: SqliteStorage,
        classifier: ClassifierHandle,
    ) -> Result<Self, rusqlite::Error> {
        let policy_service = Arc::new(
            PolicyService::open_in_memory().expect("in-memory test policy database must open"),
        );
        let state = Self::with_geo_provider(
            enrollment_token,
            Storage::sqlite(storage),
            classifier,
            Arc::new(DisabledGeoProvider),
            PathBuf::from(DEFAULT_GEO_DIRECTORY),
            DeviceIdentifier::load(Path::new("/missing/netqmon-test-mac-prefixes.json")),
            IconCacheConfig::default(),
            policy_service,
            false,
        )
        .map_err(|e| match e {
            StorageError::Sqlite(err) => err,
            _ => rusqlite::Error::InvalidQuery,
        })?;
        let state = {
            let temp_dir = tempfile::tempdir().map_err(|_| rusqlite::Error::InvalidQuery)?;
            let mut state = state
                .with_traffic_store(temp_dir.path())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            state._test_traffic_dir = Some(Arc::new(temp_dir));
            state
        };
        Ok(state)
    }

    #[allow(clippy::too_many_arguments)]
    fn with_geo_provider(
        enrollment_token: &str,
        storage: Storage,
        classifier: ClassifierHandle,
        geo_provider: Arc<dyn GeoProvider>,
        geo_directory: PathBuf,
        device_identifier: DeviceIdentifier,
        icon_cache_config: IconCacheConfig,
        policy_service: Arc<PolicyService>,
        flow_sample_matching_enabled: bool,
    ) -> Result<Self, StorageError> {
        let signature_matcher = Arc::new(classifier::ClassifierdSignatureMatcher::new(
            classifier.clone(),
        ));
        let license = Arc::new(license::LicenseCoordinator::from_env(classifier.clone()));
        let gateway = storage.gateway()?.map(|record| GatewayCredential {
            gateway_id: record.id,
            agent_token_hash: record.agent_token_hash,
        });
        let gateway_auth = Arc::new(RwLock::new(gateway.clone()));
        let query_storage = storage
            .query_reader()?
            .map(|reader| Arc::new(Mutex::new(reader)));
        let query_classifier = classifier.clone();
        let query_geo = Arc::new(RwLock::new(Arc::clone(&geo_provider)));
        let inner = Arc::new(Mutex::new(CollectorInner {
            gateway,
            storage,
            traffic_store: None,
            behavior: None,
            quality_attribution: None,
            classifier,
            geo_provider,
            geo_directory,
            device_identifier,
            classification_cache: ClassificationCache::default(),
            service_bindings: ServiceBindingCache::default(),
            dns_domains: DnsDomainCache::default(),
            favicon_endpoints: FaviconEndpointCache::default(),
            pending_probe_requests: Vec::new(),
            policy_flow_contexts: policy::FlowContextCache::default(),
            pending_flow_samples: policy::PendingFlowSamples::default(),
            public_address: None,
            realtime: RealtimeEngine::default(),
            accepted_batches: 0,
            dedupe_hits: 0,
            traffic_bytes: 0,
        }));
        let policy_hub = PolicyHub::new();
        let processing = Arc::new(Mutex::new(ClassificationWriter));
        let callback_processing = Arc::clone(&processing);
        let weak = Arc::downgrade(&inner);
        let callback_policy_hub = policy_hub.clone();
        let sampling = Arc::new(dpi::SamplingService::new(
            !cfg!(test) && flow_sample_matching_enabled,
            dpi::default_engine(),
            signature_matcher,
            move |cached| {
                if let Some(inner) = weak.upgrade() {
                    let processing_guard = callback_processing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let result = process_sample(&inner, &cached, &processing_guard);
                    if result.as_ref().is_ok_and(Vec::is_empty) {
                        inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .pending_flow_samples
                            .defer(cached, std::time::Instant::now());
                    }
                    match result {
                        Ok(decisions) => {
                            for (batch, attribution) in decisions {
                                queue_policy_flow_decisions(
                                    &callback_policy_hub,
                                    &batch,
                                    std::slice::from_ref(&attribution),
                                );
                            }
                        }
                        Err(error) => tracing::warn!(%error, "sample classification update failed"),
                    }
                }
            },
        ));
        Ok(Self {
            quality: quality::QualityService::open(Path::new(":memory:")),
            enrollment_token_hash: hash_token(enrollment_token),
            gateway_auth,
            inner,
            processing,
            retention_lock: Arc::new(tokio::sync::Mutex::new(())),
            query_storage,
            traffic_queries: None,
            session_storage_health: None,
            traffic_reopen_required: None,
            operational_diagnostics: Arc::new(RwLock::new(OperationalDiagnostics {
                last_ingest_rejection: None,
                compaction: ArchiveCompactionHealth {
                    scan_parts_limit: netqmon_storage::query::QueryLimits::from_env().scan_parts,
                    ..ArchiveCompactionHealth::default()
                },
            })),
            behavior_cache: behavior::BehaviorCacheHandle::default(),
            query_classifier,
            query_geo,
            device_identity_cache: Arc::new(RwLock::new(HashMap::new())),
            last_compaction_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            icon_service: Arc::new(IconService::new(icon_cache_config)),
            sampling,
            license,
            demo_provider: None,
            policy_service,
            policy_hub,
            reporting: Arc::default(),
            #[cfg(test)]
            _test_traffic_dir: None,
        })
    }

    fn with_traffic_store(self, dir: &Path) -> Result<Self, Box<dyn Error>> {
        let db = self.lock().storage.database_file_path();
        self.attach_traffic_store(TrafficDirectory::validate(dir, db.as_deref())?)
    }

    fn attach_traffic_store(
        mut self,
        TrafficDirectory(dir): TrafficDirectory<'_>,
    ) -> Result<Self, Box<dyn Error>> {
        std::fs::create_dir_all(dir)?;
        let parent = dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
        let store_queries = query_api::store::StoreQueries::open(dir)?;
        let health_handle = store_queries.backend.session_storage_health_handle();
        let reopen_required = store_queries.backend.reopen_required_handle();
        let traffic = Arc::new(Mutex::new(store_queries));
        self.lock().traffic_store = Some(Arc::clone(&traffic));
        self.traffic_queries = Some(traffic);
        self.session_storage_health = Some(health_handle);
        self.traffic_reopen_required = Some(reopen_required);
        Ok(self)
    }

    pub(crate) fn traffic_engine_requires_reopen(&self) -> bool {
        self.traffic_reopen_required
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    }

    pub(crate) fn operational_diagnostics_snapshot(&self) -> OperationalDiagnostics {
        self.operational_diagnostics
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn record_ingest_rejection(
        &self,
        code: &'static str,
        http_status: u16,
        resource: Option<&'static str>,
        env_var: Option<&'static str>,
        message: &str,
    ) {
        let occurred_at = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        let mut diag = self
            .operational_diagnostics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let consecutive_count = match diag.last_ingest_rejection.as_ref() {
            Some(prev) if prev.code == code && prev.resource == resource => {
                prev.consecutive_count.saturating_add(1)
            }
            _ => 1,
        };
        diag.last_ingest_rejection = Some(IngestRejection {
            code,
            http_status,
            resource,
            env_var,
            message: message.to_owned(),
            occurred_at,
            consecutive_count,
        });
    }

    pub(crate) fn clear_ingest_rejection(&self) {
        let mut diag = self
            .operational_diagnostics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        diag.last_ingest_rejection = None;
    }

    pub(crate) fn update_archive_part_counts(
        &self,
        traffic_parts: usize,
        session_parts: usize,
        contrib_parts: usize,
    ) {
        let mut diag = self
            .operational_diagnostics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let limit = diag.compaction.scan_parts_limit;
        diag.compaction.traffic_parts = traffic_parts;
        diag.compaction.session_parts = session_parts;
        diag.compaction.contrib_parts = contrib_parts;
        diag.compaction.parts_pressure = limit > 0 && traffic_parts.saturating_mul(2) >= limit;
    }

    pub(crate) fn record_compaction_result(
        &self,
        archive: &'static str,
        error: Option<&std::io::Error>,
        now_ms: u64,
    ) {
        let mut diag = self
            .operational_diagnostics
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match error {
            None => {
                if diag
                    .compaction
                    .last_error
                    .as_ref()
                    .is_some_and(|err| err.archive == archive)
                {
                    diag.compaction.last_error = None;
                }
                if archive == "traffic" {
                    diag.compaction.last_compaction_at = Some(now_ms);
                }
            }
            Some(err) => {
                let message = err.to_string();
                let (code, resource, env_var) = if err.kind() == std::io::ErrorKind::WouldBlock {
                    ("pinned", None, None)
                } else if err.kind() == std::io::ErrorKind::StorageFull
                    && message.contains("CapacityExhausted")
                {
                    let (resource, env_var) = classify_capacity_exhausted_resource(&message);
                    ("capacity_exhausted", resource, env_var)
                } else {
                    ("io_error", None, None)
                };
                let consecutive_failures = match diag.compaction.last_error.as_ref() {
                    Some(prev) if prev.archive == archive && prev.code == code => {
                        prev.consecutive_failures.saturating_add(1)
                    }
                    _ => 1,
                };
                diag.compaction.last_error = Some(CompactionErrorInfo {
                    archive,
                    code,
                    resource,
                    env_var,
                    message,
                    occurred_at: now_ms,
                    consecutive_failures,
                });
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, CollectorInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn query(&self) -> QueryContext<'_> {
        if let Some(source) = &self.query_storage {
            let reader = source
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .query_reader();
            if let Ok(Some(storage)) = reader {
                return QueryContext {
                    storage: QueryStorage::Independent(storage),
                    classifier: self.query_classifier.clone(),
                    geo_provider: Arc::clone(
                        &self
                            .query_geo
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    ),
                };
            }
        }
        let inner = self.lock();
        let classifier = inner.classifier.clone();
        let geo_provider = Arc::clone(&inner.geo_provider);
        let storage = match inner.storage.query_reader() {
            Ok(Some(storage)) => QueryStorage::Independent(storage),
            Ok(None) => QueryStorage::Locked(inner),
            Err(error) => {
                tracing::warn!(%error, "independent query connection unavailable");
                QueryStorage::Locked(inner)
            }
        };
        QueryContext {
            storage,
            classifier,
            geo_provider,
        }
    }

    fn query_geo_provider(&self) -> Arc<dyn GeoProvider> {
        Arc::clone(
            &self
                .query_geo
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Resolves a controller device id to its immutable `(gateway_id, mac)`
    /// pair using a bounded in-memory cache so client detail queries do not
    /// open and close a SQLite connection on every request.
    fn resolve_device_identity(
        &self,
        id: i64,
    ) -> Result<Option<(String, Vec<u8>)>, query_api::store::ApiError> {
        const DEVICE_IDENTITY_CACHE_CAPACITY: usize = 4_096;
        if let Some(hit) = self
            .device_identity_cache
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .cloned()
        {
            return Ok(Some(hit));
        }
        let inner = self.query();
        let identity = query_api::store::device_identity(inner.storage.connection(), id)?;
        if let Some(pair) = identity.as_ref() {
            let mut cache = self
                .device_identity_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= DEVICE_IDENTITY_CACHE_CAPACITY {
                cache.clear();
            }
            cache.insert(id, pair.clone());
        }
        Ok(identity)
    }

    fn enrollment_token_matches(&self, token: &str) -> bool {
        bool::from(self.enrollment_token_hash.ct_eq(&hash_token(token)))
    }

    fn enroll(&self, request: &EnrollRequest) -> Result<Enrollment, EnrollError> {
        let mut inner = self.lock();
        let now_ms = unix_time_ms();
        if let Some(record) = inner.storage.gateway().map_err(|_| EnrollError::Storage)? {
            let stale_before_ms = now_ms.saturating_sub(GATEWAY_REPLACEMENT_STALE_AFTER_MS);
            if record.last_seen_ms <= stale_before_ms {
                let agent_token = random_hex(32).map_err(|_| EnrollError::Random)?;
                let agent_token_hash = hash_token(&agent_token);
                let replaced = inner
                    .storage
                    .replace_stale_gateway(
                        &record.id,
                        &request.gateway_name,
                        &request.agent_version,
                        &agent_token_hash,
                        stale_before_ms,
                        now_ms,
                    )
                    .map_err(|_| EnrollError::Storage)?;
                if !replaced {
                    tracing::debug!(gateway_id = %record.id, "stale gateway enrollment lost a concurrent replacement");
                    return Err(EnrollError::GatewayAlreadyEnrolled);
                }
                let cred = GatewayCredential {
                    gateway_id: record.id.clone(),
                    agent_token_hash,
                };
                inner.gateway = Some(cred.clone());
                *self
                    .gateway_auth
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cred);
                inner
                    .realtime
                    .gateway_status(&record.id, "enrolled", now_ms);
                tracing::info!(
                    gateway_id = %record.id,
                    previous_last_seen_ms = record.last_seen_ms,
                    "stale gateway credentials rotated during enrollment"
                );
                return Ok(Enrollment {
                    gateway_id: record.id,
                    agent_token,
                });
            }
            tracing::debug!(
                gateway_id = %record.id,
                last_seen_ms = record.last_seen_ms,
                "enrollment rejected because gateway is still active"
            );
            return Err(EnrollError::GatewayAlreadyEnrolled);
        }
        if inner.gateway.is_some() {
            tracing::warn!(
                "enrollment rejected because the in-memory gateway has no persisted record"
            );
            return Err(EnrollError::GatewayAlreadyEnrolled);
        }
        let gateway_id = random_hex(16).map_err(|_| EnrollError::Random)?;
        let agent_token = random_hex(32).map_err(|_| EnrollError::Random)?;
        let agent_token_hash = hash_token(&agent_token);
        let saved = inner
            .storage
            .save_gateway(
                &gateway_id,
                &request.gateway_name,
                &request.agent_version,
                &agent_token_hash,
                now_ms,
            )
            .map_err(|_| EnrollError::Storage)?;
        if !saved {
            return Err(EnrollError::GatewayAlreadyEnrolled);
        }
        let cred = GatewayCredential {
            gateway_id: gateway_id.clone(),
            agent_token_hash,
        };
        inner.gateway = Some(cred.clone());
        *self
            .gateway_auth
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(cred);
        inner
            .realtime
            .gateway_status(&gateway_id, "enrolled", now_ms);
        Ok(Enrollment {
            gateway_id,
            agent_token,
        })
    }

    fn authenticate(&self, token: &str) -> Option<String> {
        let token_hash = hash_token(token);
        {
            let guard = self
                .gateway_auth
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(gateway) = guard.as_ref() {
                return bool::from(gateway.agent_token_hash.ct_eq(&token_hash))
                    .then(|| gateway.gateway_id.clone());
            }
        }
        let inner = self.lock();
        inner.gateway.as_ref().and_then(|gateway| {
            bool::from(gateway.agent_token_hash.ct_eq(&token_hash))
                .then(|| gateway.gateway_id.clone())
        })
    }

    #[cfg(test)]
    fn accept_batch(
        &self,
        batch: &TelemetryBatch,
    ) -> Result<BatchDisposition, TelemetryIngestError> {
        self.accept_owned_batch(batch.clone())
    }

    fn accept_owned_batch(
        &self,
        mut batch: TelemetryBatch,
    ) -> Result<BatchDisposition, TelemetryIngestError> {
        let processing_guard = self
            .processing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut work, domains) = {
            let mut inner = self.lock();
            inner.dns_domains.observe(&batch);
            // Query via the writer connection rather than `self.query_storage`:
            // `query_storage` is an idle `BEGIN DEFERRED` connection factory and
            // querying it directly would pin a WAL read snapshot forever.
            let domains = resolve_batch_domains(&inner.storage, &batch)?;
            let work = processing_guard.take_work(&mut inner);
            (work, domains)
        };
        let analyses = self.sampling.lookup_batch(&batch);
        let prepared = (|| -> Result<_, TelemetryIngestError> {
            let recent_dns_domains = if work.dns_domains.has_live_evicted_history() {
                let query_reader = if let Some(source) = &self.query_storage {
                    source
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .query_reader()?
                } else {
                    None
                };
                if let Some(storage) = query_reader {
                    resolve_evicted_dns_domains(
                        &storage,
                        &work.dns_domains,
                        &batch,
                        &analyses,
                        &domains,
                    )?
                } else {
                    let inner = self.lock();
                    resolve_evicted_dns_domains(
                        &inner.storage,
                        &work.dns_domains,
                        &batch,
                        &analyses,
                        &domains,
                    )?
                }
            } else {
                vec![None; batch.flows.len()]
            };
            work.favicon_endpoints
                .observe_results(&work.classifier, &batch);
            let attributions = classify_resolved_batch(
                &work.classifier,
                work.geo_provider.as_ref(),
                &mut work.service_bindings,
                &work.dns_domains,
                &mut work.favicon_endpoints,
                &batch,
                &analyses,
                false,
                &domains,
                &recent_dns_domains,
                Some(&mut work.classification_cache),
            )?;
            let mut supplemental_evidence = work.device_identifier.destination_evidence_cached(
                &work.classifier,
                &batch,
                &attributions,
            );
            for (mac, evidence) in DeviceIdentifier::discovery_evidence(
                &work.classifier,
                &batch.device_discovery_observations,
            ) {
                if !evidence.is_empty() {
                    supplemental_evidence
                        .entry(mac)
                        .or_default()
                        .extend(evidence);
                }
            }
            for flow in &mut batch.flows {
                flow_scope::normalize_special_endpoint_scope(flow);
            }
            let mut seen_macs: std::collections::HashSet<Vec<u8>> = batch
                .device_observations
                .iter()
                .map(|item| item.mac.clone())
                .collect();
            if !supplemental_evidence.is_empty() {
                let mut extra_obs = Vec::new();
                for flow in &batch.flows {
                    if supplemental_evidence.contains_key(&flow.client_mac)
                        && matches!(flow.client_ip.len(), 4 | 16)
                        && seen_macs.insert(flow.client_mac.clone())
                    {
                        extra_obs.push(netqmon_protocol::v1::DeviceObservation {
                            mac: flow.client_mac.clone(),
                            ip: flow.client_ip.clone(),
                            last_seen_unix_ms: flow.last_seen_unix_ms,
                            ..Default::default()
                        });
                    }
                }
                batch.device_observations.extend(extra_obs);
            }
            if !batch.device_discovery_observations.is_empty() {
                let mut seen_mac_ips: std::collections::HashSet<(Vec<u8>, Vec<u8>)> = batch
                    .device_observations
                    .iter()
                    .map(|item| (item.mac.clone(), item.ip.clone()))
                    .collect();
                let mut extra_obs = Vec::new();
                for discovery in &batch.device_discovery_observations {
                    if discovery.mac.len() != 6 || !matches!(discovery.ip.len(), 4 | 16) {
                        continue;
                    }
                    if !seen_mac_ips.insert((discovery.mac.clone(), discovery.ip.clone())) {
                        continue;
                    }
                    extra_obs.push(netqmon_protocol::v1::DeviceObservation {
                        mac: discovery.mac.clone(),
                        ip: discovery.ip.clone(),
                        hostname: discovery.hostname.clone(),
                        last_seen_unix_ms: discovery.observed_at_unix_ms,
                        dhcp: None,
                    });
                }
                batch.device_observations.extend(extra_obs);
            }
            let historical_evidence = if batch.device_observations.is_empty() {
                std::collections::HashMap::new()
            } else {
                let inner = self.lock();
                let mut historical_evidence =
                    std::collections::HashMap::with_capacity(batch.device_observations.len());
                for observation in &batch.device_observations {
                    if !historical_evidence.contains_key(&observation.mac) {
                        historical_evidence.insert(
                            observation.mac.clone(),
                            inner
                                .storage
                                .device_evidence(&batch.gateway_id, &observation.mac)?,
                        );
                    }
                }
                historical_evidence
            };
            let device_identities = if batch.device_observations.is_empty() {
                Vec::new()
            } else {
                work.device_identifier.identify_batch(
                    &work.classifier,
                    &batch.device_observations,
                    &historical_evidence,
                    &supplemental_evidence,
                )
            };
            Ok((batch, attributions, device_identities))
        })();
        let mut inner = self.lock();
        work.restore(&mut inner);
        let (effective_batch, attributions, device_identities) = prepared?;
        let mut ready_samples = Vec::new();
        let mut late_sample_decisions = Vec::new();
        let persist_started = std::time::Instant::now();
        let persisted = inner.persist_classified_batch(
            &effective_batch,
            &attributions,
            &device_identities,
            unix_time_ms(),
        );
        tracing::debug!(
            elapsed_us = persist_started.elapsed().as_micros(),
            flows = effective_batch.flows.len(),
            success = persisted.is_ok(),
            "telemetry storage transaction completed"
        );
        let result = match persisted? {
            PersistDisposition::Duplicate => {
                inner.dedupe_hits = inner.dedupe_hits.saturating_add(1);
                Ok(BatchDisposition::Duplicate)
            }
            PersistDisposition::Accepted => {
                inner
                    .policy_flow_contexts
                    .observe(&effective_batch, std::time::Instant::now());
                ready_samples = {
                    let CollectorInner {
                        policy_flow_contexts,
                        pending_flow_samples,
                        ..
                    } = &mut *inner;
                    pending_flow_samples.take_ready(policy_flow_contexts, std::time::Instant::now())
                };
                self.sampling.observe_telemetry(&effective_batch);
                let observed_at = if effective_batch.sent_at == 0 {
                    unix_time_ms()
                } else {
                    effective_batch.sent_at
                };
                let received_at = unix_time_ms();
                inner
                    .realtime
                    .update(&effective_batch, &attributions, observed_at, received_at);
                inner.accepted_batches = inner.accepted_batches.saturating_add(1);
                inner.traffic_bytes =
                    effective_batch
                        .flows
                        .iter()
                        .fold(inner.traffic_bytes, |total, flow| {
                            total
                                .saturating_add(flow.upload_bytes)
                                .saturating_add(flow.download_bytes)
                        });
                let requests =
                    inner
                        .favicon_endpoints
                        .schedule(&effective_batch, &attributions, observed_at);
                inner.pending_probe_requests.extend(requests);
                Ok(BatchDisposition::Accepted)
            }
        };
        if matches!(&result, Ok(BatchDisposition::Accepted)) {
            drop(inner);
            for sample in ready_samples {
                match process_sample(&self.inner, &sample, &processing_guard) {
                    Ok(mut decisions) => late_sample_decisions.append(&mut decisions),
                    Err(error) => {
                        tracing::warn!(%error, "deferred sample classification update failed");
                        self.lock()
                            .pending_flow_samples
                            .defer(sample, std::time::Instant::now());
                    }
                }
            }
            queue_policy_flow_decisions(&self.policy_hub, &effective_batch, &attributions);
            for (late_batch, attribution) in late_sample_decisions {
                queue_policy_flow_decisions(
                    &self.policy_hub,
                    &late_batch,
                    std::slice::from_ref(&attribution),
                );
            }
        } else {
            drop(inner);
        }
        result
    }

    fn take_probe_requests(&self) -> Vec<ProbeRequest> {
        std::mem::take(&mut self.lock().pending_probe_requests)
    }

    fn apply_traffic_retention(
        &self,
        _retention_guard: &tokio::sync::OwnedMutexGuard<()>,
        now: u64,
        policy: &netqmon_storage::RetentionPolicy,
    ) -> Result<(), TrafficRetentionFailure> {
        let Some(traffic_queries) = self.traffic_queries.clone() else {
            return Ok(());
        };
        let mut queries = traffic_queries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        queries
            .apply_flow_sessions_retention(now, policy)
            .map_err(|error| TrafficRetentionFailure {
                error,
                post_commit: queries.backend.last_retention_error_was_post_commit(),
            })
    }

    #[cfg(test)]
    fn run_maintenance_at(&self, retention: bool, now: u64) -> Result<bool, StorageError> {
        if tokio::runtime::Handle::try_current().is_err() {
            let _guard = self.retention_lock.blocking_lock();
            return self
                .run_maintenance_locked(
                    if retention {
                        MaintenanceKind::Retention
                    } else {
                        MaintenanceKind::Rollup
                    },
                    now,
                )
                .map(|_| true);
        }
        if let Ok(_guard) = self.retention_lock.try_lock() {
            return self
                .run_maintenance_locked(
                    if retention {
                        MaintenanceKind::Retention
                    } else {
                        MaintenanceKind::Rollup
                    },
                    now,
                )
                .map(|_| true);
        }
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = self.retention_lock.blocking_lock();
                    self.run_maintenance_locked(
                        if retention {
                            MaintenanceKind::Retention
                        } else {
                            MaintenanceKind::Rollup
                        },
                        now,
                    )
                    .map(|_| true)
                })
                .join()
                .expect("maintenance worker thread must not panic")
        })
    }

    fn retention_policy(
        &self,
        inner: &CollectorInner,
    ) -> Result<netqmon_storage::RetentionPolicy, StorageError> {
        if self.is_demo() {
            Ok(demo::seed::demo_retention_policy())
        } else {
            Ok(inner.storage.load_retention_policy()?)
        }
    }

    fn run_maintenance_locked(
        &self,
        kind: MaintenanceKind,
        now: u64,
    ) -> Result<CompactionOutcome, StorageError> {
        let (policy, traffic_store) = {
            let inner = self.lock();
            let traffic_store = inner.traffic_store.clone();
            let policy = if traffic_store.is_some() || kind == MaintenanceKind::Retention {
                Some(self.retention_policy(&inner)?)
            } else {
                None
            };
            (policy, traffic_store)
        };
        if let Some(traffic) = traffic_store {
            let policy = policy.expect("loaded retention policy");
            let deferred_reclaim = traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .backend
                .maintain_retention_with_deferred_reclaim(
                    now,
                    netqmon_storage::engine::TrafficRetention {
                        minute_days: policy.minute_days,
                        hour_days: policy.hour_days,
                        day_days: policy.day_days,
                    },
                    policy.flow_sessions_days,
                )
                .map_err(StorageError::Traffic)?;
            // Run directory scans, file unlinks, and dir fsyncs outside `traffic.lock()`
            // so telemetry ingestion and interactive queries are not stalled by reclaim I/O.
            if let Some(reclaim) = deferred_reclaim {
                reclaim.run().map_err(StorageError::Traffic)?;
            }
            let due = self
                .last_compaction_ms
                .load(std::sync::atomic::Ordering::Relaxed);
            let (parts_trigger, initial_part_counts) = {
                let guard = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let counts = guard.backend.archive_part_counts().ok();
                let recommended = match guard.backend.compaction_recommended() {
                    Ok(recommended) => recommended,
                    Err(error) => {
                        tracing::warn!(%error, "traffic compaction part-count check failed");
                        false
                    }
                };
                (recommended, counts)
            };
            if let Some((traffic_parts, session_parts, contrib_parts)) = initial_part_counts {
                self.update_archive_part_counts(traffic_parts, session_parts, contrib_parts);
            }
            let mut compaction = CompactionOutcome::NotDue;
            if now.saturating_sub(due) >= COMPACTION_INTERVAL_MS || parts_trigger {
                if parts_trigger && now.saturating_sub(due) < COMPACTION_INTERVAL_MS {
                    tracing::info!(
                        "running traffic archive compaction early: manifest part count exceeds the query safety threshold"
                    );
                }
                compaction = CompactionOutcome::Completed;
                let traffic_result = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .backend
                    .compact_archive();
                if let Err(error) = &traffic_result {
                    compaction = CompactionOutcome::RetryNextTick;
                    tracing::warn!(%error, "traffic archive compaction failed");
                }
                self.record_compaction_result("traffic", traffic_result.as_ref().err(), now);

                let sessions_result = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .backend
                    .compact_sessions();
                if let Err(error) = &sessions_result {
                    compaction = CompactionOutcome::RetryNextTick;
                    tracing::warn!(%error, "session archive compaction failed");
                }
                self.record_compaction_result("sessions", sessions_result.as_ref().err(), now);

                let contrib_result = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .backend
                    .compact_contrib();
                if let Err(error) = &contrib_result {
                    compaction = CompactionOutcome::RetryNextTick;
                    tracing::warn!(%error, "contribution archive compaction failed");
                }
                self.record_compaction_result("contrib", contrib_result.as_ref().err(), now);

                if let Ok((traffic_parts, session_parts, contrib_parts)) = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .backend
                    .archive_part_counts()
                {
                    self.update_archive_part_counts(traffic_parts, session_parts, contrib_parts);
                }
                if compaction == CompactionOutcome::Completed {
                    self.last_compaction_ms
                        .store(now, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let (memory_stats, hot_contribution_target) = {
                let guard = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    guard.backend.memory_stats(),
                    guard.backend.hot_contribution_target(),
                )
            };
            match memory_stats {
                Ok((
                    insight_rows,
                    insight_bytes,
                    hot_session_bytes,
                    hot_contribution_bytes,
                    cold_session_rows,
                    session_parts,
                    contrib_parts,
                    traffic_parts,
                )) => tracing::info!(
                    insight_rows,
                    insight_bytes,
                    hot_session_bytes,
                    hot_contribution_bytes,
                    hot_contribution_target,
                    cold_session_rows,
                    session_parts,
                    contrib_parts,
                    traffic_parts,
                    "traffic resident composition"
                ),
                Err(error) => tracing::warn!(%error, "traffic memory stats failed"),
            }
            match traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .backend
                .session_memory_stats()
            {
                Ok((sessions, evidence_bytes, attribution_bytes, contribution_buckets)) => {
                    tracing::info!(
                        sessions,
                        evidence_bytes,
                        attribution_bytes,
                        contribution_buckets,
                        "traffic hot session composition"
                    );
                }
                Err(error) => tracing::warn!(%error, "session memory stats failed"),
            }
            let (composition, dictionary_estimated_bytes) = {
                let state = traffic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (
                    state.backend.memory_composition(),
                    state.backend.dictionary_estimated_bytes(),
                )
            };
            let (
                (dictionary_entries, dictionary_bytes, policy_flows, tombstones),
                (cache_entries, cache_bytes),
            ) = composition;
            tracing::info!(
                dictionary_entries,
                dictionary_bytes,
                dictionary_estimated_bytes,
                policy_flows,
                tombstones,
                cache_entries,
                cache_bytes,
                "traffic dictionary composition"
            );
            let (fact_count, dirty_buckets, dirty_from, dirty_to) = traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .backend
                .aggregate_composition();
            tracing::info!(
                fact_count,
                dirty_buckets,
                dirty_from,
                dirty_to,
                "traffic aggregate composition"
            );
            if let Some(rss) = process_rss_bytes() {
                tracing::info!(rss, "process resident memory");
            }
            if let Some(heap) = heap_stats() {
                tracing::info!(
                    glibc_in_use = heap.in_use,
                    glibc_free = heap.free,
                    glibc_arena = heap.arena,
                    glibc_mapped = heap.mapped,
                    glibc_keep = heap.keep,
                    "glibc heap composition"
                );
            }
            return Ok(compaction);
        }
        let mut inner = self.lock();
        if kind == MaintenanceKind::Retention {
            let policy = self.retention_policy(&inner)?;
            inner.storage.run_retention(now, policy)?;
        } else {
            inner.storage.roll_up_hour_and_day(now)?;
        }
        Ok(CompactionOutcome::NotApplicable)
    }

    fn prune_expired_dns(
        &self,
        now: u64,
        batch_size: usize,
    ) -> Result<DnsPruneBatch, StorageError> {
        let mut inner = self.lock();
        if !matches!(&inner.storage, Storage::Sqlite(_)) {
            return Ok(DnsPruneBatch {
                deleted: 0,
                progress: DnsPruneProgress::Complete,
            });
        }
        let policy = self.retention_policy(&inner)?;
        match &mut inner.storage {
            Storage::Sqlite(sqlite) => sqlite
                .prune_dns_observations(now, policy.dns_days, batch_size)
                .map(|(deleted, complete)| DnsPruneBatch {
                    deleted,
                    progress: if complete {
                        DnsPruneProgress::Complete
                    } else {
                        DnsPruneProgress::MorePending
                    },
                })
                .map_err(Into::into),
            Storage::ClickHouse(_) => Ok(DnsPruneBatch {
                deleted: 0,
                progress: DnsPruneProgress::Complete,
            }),
        }
    }

    fn maybe_checkpoint_sqlite_wal(&self) {
        self.checkpoint_sqlite_wal_if_larger_than(sqlite_wal_truncate_threshold_bytes());
    }

    fn force_checkpoint_sqlite_wal(&self) {
        if sqlite_wal_truncate_threshold_bytes() == 0 {
            return;
        }
        self.checkpoint_sqlite_wal_if_larger_than(1);
    }

    fn checkpoint_sqlite_wal_if_larger_than(&self, threshold_bytes: u64) {
        if threshold_bytes == 0 {
            return;
        }
        let Some(path) = self.sqlite_checkpoint_path() else {
            return;
        };
        Self::checkpoint_sqlite_path(&path, threshold_bytes);
    }

    fn sqlite_checkpoint_path(&self) -> Option<PathBuf> {
        self.lock().storage.database_file_path()
    }

    fn checkpoint_sqlite_path(path: &Path, threshold_bytes: u64) {
        match SqliteStorage::checkpoint_wal_if_larger_than(path, threshold_bytes) {
            Ok(Some(stats)) if stats.busy == 0 => tracing::info!(
                threshold_bytes,
                wal_bytes_before = stats.wal_bytes_before,
                wal_bytes_after = stats.wal_bytes_after,
                elapsed_us = stats.elapsed_us,
                log_frames = stats.log_frames,
                checkpointed_frames = stats.checkpointed_frames,
                "SQLite WAL threshold checkpoint completed"
            ),
            Ok(Some(stats)) => tracing::warn!(
                threshold_bytes,
                wal_bytes_before = stats.wal_bytes_before,
                wal_bytes_after = stats.wal_bytes_after,
                elapsed_us = stats.elapsed_us,
                log_frames = stats.log_frames,
                checkpointed_frames = stats.checkpointed_frames,
                busy = stats.busy,
                "SQLite WAL threshold checkpoint was busy"
            ),
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, threshold_bytes, "SQLite WAL threshold checkpoint failed")
            }
        }
    }

    #[cfg(test)]
    fn stats(&self) -> IngestStats {
        let inner = self.lock();
        IngestStats {
            accepted_batches: inner.accepted_batches,
            dedupe_hits: inner.dedupe_hits,
            traffic_bytes: inner.traffic_bytes,
        }
    }

    fn realtime_snapshot(&self) -> Arc<RealtimeSnapshot> {
        if let Some(demo) = &self.demo_provider {
            return demo.snapshot();
        }
        self.lock().realtime.snapshot()
    }

    fn realtime_subscription(
        &self,
    ) -> (
        Arc<RealtimeSnapshot>,
        tokio::sync::broadcast::Receiver<RealtimeEvent>,
    ) {
        if let Some(demo) = &self.demo_provider {
            return (demo.snapshot(), demo.subscribe());
        }
        let inner = self.lock();
        (inner.realtime.snapshot(), inner.realtime.subscribe())
    }

    fn icon_service(&self) -> Arc<IconService> {
        self.icon_service.clone()
    }

    fn icon_application_context(
        &self,
        id: &str,
    ) -> (
        Option<classifier::EntityMetadata>,
        Option<classifier::EntityMetadata>,
    ) {
        let classifier = self.lock().classifier.clone();
        let application = classifier.application_metadata(id);
        let organization = application.as_ref().and_then(|metadata| {
            metadata
                .organization_id
                .as_ref()
                .and_then(|organization_id| classifier.organization_metadata(organization_id))
        });
        (application, organization)
    }

    fn icon_organization_context(&self, id: &str) -> Option<classifier::EntityMetadata> {
        let classifier = self.lock().classifier.clone();
        classifier.organization_metadata(id)
    }
}

struct QueryContext<'a> {
    storage: QueryStorage<'a>,
    classifier: ClassifierHandle,
    geo_provider: Arc<dyn GeoProvider>,
}

enum QueryStorage<'a> {
    Independent(Storage),
    Locked(MutexGuard<'a, CollectorInner>),
}

impl std::ops::Deref for QueryStorage<'_> {
    type Target = Storage;
    fn deref(&self) -> &Storage {
        match self {
            Self::Independent(storage) => storage,
            Self::Locked(inner) => &inner.storage,
        }
    }
}

struct ClassificationWork {
    classifier: ClassifierHandle,
    geo_provider: Arc<dyn GeoProvider>,
    device_identifier: DeviceIdentifier,
    classification_cache: ClassificationCache,
    service_bindings: ServiceBindingCache,
    dns_domains: DnsDomainCache,
    favicon_endpoints: FaviconEndpointCache,
}

struct ClassificationWriter;

impl ClassificationWriter {
    fn take_work(&self, inner: &mut CollectorInner) -> ClassificationWork {
        ClassificationWork {
            classifier: inner.classifier.clone(),
            geo_provider: Arc::clone(&inner.geo_provider),
            device_identifier: inner.device_identifier.clone(),
            classification_cache: std::mem::take(&mut inner.classification_cache),
            service_bindings: std::mem::take(&mut inner.service_bindings),
            dns_domains: std::mem::take(&mut inner.dns_domains),
            favicon_endpoints: std::mem::take(&mut inner.favicon_endpoints),
        }
    }
}

impl ClassificationWork {
    fn restore(self, inner: &mut CollectorInner) {
        inner.classification_cache = self.classification_cache;
        inner.service_bindings = self.service_bindings;
        inner.dns_domains = self.dns_domains;
        inner.favicon_endpoints = self.favicon_endpoints;
    }
}

struct CollectorInner {
    gateway: Option<GatewayCredential>,
    storage: Storage,
    traffic_store: Option<Arc<Mutex<query_api::store::StoreQueries>>>,
    behavior: Option<behavior::Handoff>,
    quality_attribution: Option<Arc<QualityAttributionHandoff>>,
    classifier: ClassifierHandle,
    geo_provider: Arc<dyn GeoProvider>,
    geo_directory: PathBuf,
    realtime: RealtimeEngine,
    device_identifier: DeviceIdentifier,
    classification_cache: ClassificationCache,
    service_bindings: ServiceBindingCache,
    dns_domains: DnsDomainCache,
    favicon_endpoints: FaviconEndpointCache,
    pending_probe_requests: Vec<ProbeRequest>,
    policy_flow_contexts: policy::FlowContextCache,
    pending_flow_samples: policy::PendingFlowSamples,
    public_address: Option<(String, u64)>,
    accepted_batches: u64,
    dedupe_hits: u64,
    traffic_bytes: u64,
}

impl CollectorInner {
    fn persist_classified_batch(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        device_identities: &[netqmon_storage::DeviceIdentityUpdate],
        received_at: u64,
    ) -> Result<PersistDisposition, StorageError> {
        let disposition = if let (Some(traffic), Storage::Sqlite(sqlite)) =
            (&self.traffic_store, &mut self.storage)
        {
            behavior::write(
                self.behavior.as_ref(),
                traffic,
                &batch.gateway_id,
                |backend| {
                    sqlite.persist_traffic_batch(
                        backend,
                        batch,
                        attributions,
                        device_identities,
                        received_at,
                    )
                },
            )?
        } else {
            let clickhouse_backend = self.storage.clickhouse_storage().is_some();
            let disposition = self.storage.persist_classified_batch(
                batch,
                attributions,
                device_identities,
                received_at,
            )?;
            // Live behavior on ClickHouse consumes only committed batches. The
            // producer never scans ClickHouse; a failed reconstruction marks the
            // covered minutes degraded instead of inventing a complete window.
            if clickhouse_backend && disposition == PersistDisposition::Accepted {
                self.forward_clickhouse_behavior(batch, attributions, received_at);
            }
            disposition
        };
        if disposition == PersistDisposition::Accepted {
            if let Some(handoff) = &self.quality_attribution {
                for (flow, attribution) in batch.flows.iter().zip(attributions) {
                    handoff.traffic(&batch.gateway_id, &batch.boot_id, flow, attribution);
                }
            }
            self.record_public_address(batch, received_at);
        }
        Ok(disposition)
    }

    /// Forwards a committed `ClickHouse` batch into the bounded behavior window.
    ///
    /// Runs after the write returns `Accepted`, so an uncommitted or duplicate
    /// batch never contributes. The known-device lookup is bounded and only
    /// issued while the feature is enabled; a failure records handoff loss
    /// rather than publishing a partial feed as complete.
    fn forward_clickhouse_behavior(
        &self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        received_at: u64,
    ) {
        let Some(handoff) = self.behavior.as_ref() else {
            return;
        };
        let Some(clickhouse) = self.storage.clickhouse_storage() else {
            return;
        };
        let macs = batch
            .flows
            .iter()
            .map(|flow| flow.client_mac.clone())
            .collect::<Vec<_>>();
        let changes = match clickhouse.behavior_known_device_macs(&batch.gateway_id, &macs) {
            Ok(known) => netqmon_storage::engine::clickhouse_behavior_changes(
                GatewayId(netqmon_storage::clickhouse::behavior_gateway_id(
                    &batch.gateway_id,
                )),
                &batch.flows,
                attributions,
                batch.sent_at,
                received_at,
                handoff.limit(),
                |mac| known.contains(mac),
            ),
            Err(error) => {
                tracing::warn!(
                    %error,
                    gateway_id = %batch.gateway_id,
                    "could not resolve committed devices for behavior analysis"
                );
                handoff.record_loss(1, i64::try_from(batch.sent_at).unwrap_or(i64::MAX));
                return;
            }
        };
        handoff.send_clickhouse(&batch.gateway_id, changes);
    }

    /// Records a normalized address change without failing telemetry: the
    /// history only places the gateway on the map, and a retried batch would
    /// be a duplicate. The Agent is not a trust boundary, so private, reserved,
    /// malformed and overlong values are dropped here.
    fn record_public_address(&mut self, batch: &TelemetryBatch, received_at: u64) {
        const REFRESH_INTERVAL_MS: u64 = 60 * 60 * 1_000;
        let Some(address) = batch
            .health
            .as_ref()
            .and_then(|health| netqmon_protocol::normalize_public_address(&health.public_address))
        else {
            return;
        };
        if let Some((cached, cached_at)) = &self.public_address
            && cached == &address
            && received_at.saturating_sub(*cached_at) < REFRESH_INTERVAL_MS
        {
            return;
        }
        match self
            .storage
            .record_gateway_public_address(&batch.gateway_id, &address, received_at)
        {
            Ok(_) => self.public_address = Some((address, received_at)),
            Err(error) => {
                tracing::warn!(%error, "gateway public address could not be recorded");
            }
        }
    }

    fn reclassify_sample_in_all_directions(
        &mut self,
        gateway: &str,
        flow: &netqmon_protocol::v1::FlowDelta,
        attribution: &FlowAttribution,
    ) -> Result<(), StorageError> {
        if let Some(traffic) = &self.traffic_store {
            return behavior::write(self.behavior.as_ref(), traffic, gateway, |backend| {
                let observed_at = unix_time_ms();
                let mut flow = flow.clone();
                // Flow samples do not carry direction. Match the exact lifetime in
                // each direction, as ClickHouse does for active flows.
                for direction in [
                    Direction::Unspecified,
                    Direction::Upload,
                    Direction::Download,
                ] {
                    flow.direction = direction.into();
                    backend
                        .reclassify_flow(gateway, &flow, attribution, observed_at)
                        .map_err(StorageError::Traffic)?;
                }
                Ok(())
            });
        }
        self.storage.reclassify_flow(gateway, flow, attribution)
    }
}

#[derive(Clone)]
struct GatewayCredential {
    gateway_id: String,
    agent_token_hash: [u8; 32],
}

struct Enrollment {
    gateway_id: String,
    agent_token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BatchDisposition {
    Accepted,
    Duplicate,
}

#[derive(Debug)]
enum TelemetryIngestError {
    ClassifierUnavailable(String),
    Storage(StorageError),
}

impl From<StorageError> for TelemetryIngestError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IngestStats {
    accepted_batches: u64,
    dedupe_hits: u64,
    traffic_bytes: u64,
}

#[cfg(test)]
mod tests;
