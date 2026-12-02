//! Bounded, authenticated telemetry ingestion for netqmon.

mod auth;
mod classification_cache;
mod classifier;
mod device_identification;
mod dpi;
mod icons;
pub mod insights;
mod license;
mod policy;
mod query_api;
mod realtime;
mod recognition_diagnostics;
mod ui;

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
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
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
#[cfg(feature = "storage-v2")]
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
const STORAGE_BACKEND_V2: &str = "v2";
const STORAGE_BACKEND_CLICKHOUSE: &str = "clickhouse";
const DEFAULT_STORAGE_BACKEND: &str = STORAGE_BACKEND_V2;
const STORAGE_V2_DIR_ENV: &str = "NETQMON_STORAGE_V2_QUERY_DIR";
const DEFAULT_MAC_DATASET_FILENAME: &str = "mac-prefixes.json";
const DEFAULT_MAC_DATASET_SOURCE_URL: &str = "https://standards-oui.ieee.org/oui/oui.txt,https://standards-oui.ieee.org/oui28/mam.txt,https://standards-oui.ieee.org/oui36/oui36.txt";
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_FLOWS_PER_BATCH: usize = 10_000;
const MAX_DISCOVERY_OBSERVATIONS_PER_BATCH: usize = 10_000;
const MAX_PROBE_RESULTS_PER_BATCH: usize = 64;
const MAX_HASHES_PER_FAVICON_RESULT: usize = 8;
const MIN_UNAMBIGUOUS_SIGNATURE_CONFIDENCE: f64 = 0.80;
const GATEWAY_REPLACEMENT_STALE_AFTER_MS: u64 = 5 * 60 * 1_000;
const ROLLUP_INTERVAL: Duration = Duration::from_secs(60);
const RETENTION_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const MAC_DATASET_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(not(test))]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(test)]
const REQUEST_TIMEOUT: Duration = Duration::from_millis(25);
const HEX: &[u8; 16] = b"0123456789abcdef";

#[cfg(feature = "storage-v2")]
fn sqlite_retention_budget() -> netqmon_storage::RetentionBudget {
    let defaults = netqmon_storage::RetentionBudget::default();
    let positive = |name: &str, default: u64| match std::env::var(name) {
        Ok(value) => match value.parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => {
                tracing::warn!(
                    variable = name,
                    "invalid SQLite retention budget; using default"
                );
                default
            }
        },
        Err(_) => default,
    };
    let rows = positive(
        "NETQMON_SQLITE_RETENTION_BATCH_ROWS",
        defaults.max_rows_per_batch as u64,
    );
    netqmon_storage::RetentionBudget {
        max_rows_per_batch: usize::try_from(rows).unwrap_or(defaults.max_rows_per_batch),
        transaction_target: Duration::from_millis(positive(
            "NETQMON_SQLITE_RETENTION_TRANSACTION_MS",
            100,
        )),
        total_budget: Duration::from_millis(positive("NETQMON_SQLITE_RETENTION_JOB_MS", 5_000)),
    }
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
        Err(_) => 0,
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
    let cli_probe_dir = parse_legacy_probe_dir_args(env::args_os().skip(1))?;
    let mut config = CollectorConfig::from_env()?;
    if let Some(dir) = cli_probe_dir {
        config.legacy_probe_dir = Some(dir);
    }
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

    let state = initialize_collector_state(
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
    #[cfg(feature = "storage-v2")]
    spawn_endpoint_evidence_maintenance(&state);
    spawn_maintenance(state.clone(), ROLLUP_INTERVAL, false);
    spawn_maintenance(state.clone(), RETENTION_INTERVAL, true);
    spawn_mac_dataset_updates(
        state.clone(),
        config.mac_dataset_path.clone(),
        config.mac_dataset_source_url.clone(),
        MAC_DATASET_UPDATE_INTERVAL,
    );
    license::spawn(Arc::clone(&state.license));
    spawn_classifier_probe(classifier, Arc::clone(&state.license));
    policy::push::spawn_schedule_refresh(
        Arc::clone(&state.policy_service),
        state.policy_hub.clone(),
    );

    tracing::info!(address = %config.public_addr, "public ingestion listener started");
    tracing::info!(address = %config.internal_addr, "internal listener started");

    // Close the control-plane SQLite connections on ordinary service stops so
    // the fail-closed upgrade probe can distinguish a clean restart.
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
    tokio::select! {
        result = &mut serving => result?,
        () = shutdown.clone() => {
            // Long-lived SSE sessions may outlast the service stop budget.
            if let Ok(result) = tokio::time::timeout(Duration::from_secs(4), serving).await {
                result?;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageBackendMode {
    V2,
    ClickHouse,
}

impl StorageBackendMode {
    fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw {
            STORAGE_BACKEND_V2 | "sqlite" => Ok(Self::V2),
            STORAGE_BACKEND_CLICKHOUSE => Ok(Self::ClickHouse),
            other => Err(ConfigError(format!(
                "invalid {STORAGE_BACKEND_ENV}={other:?}; expected '{STORAGE_BACKEND_V2}' (default, alias 'sqlite') or '{STORAGE_BACKEND_CLICKHOUSE}'"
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
    v2_data_dir: Option<PathBuf>,
    clickhouse_config: ClickHouseConfig,
    classifier_socket: PathBuf,
    geo_directory: PathBuf,
    mac_dataset_path: PathBuf,
    mac_dataset_source_url: String,
    icon_cache_config: IconCacheConfig,
    legacy_probe_dir: Option<PathBuf>,
}

fn parse_legacy_probe_dir_args<I, S>(args: I) -> Result<Option<PathBuf>, ConfigError>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut iter = args.into_iter().map(Into::into);
    let mut probe_dir = None;
    while let Some(arg) = iter.next() {
        let lossy = arg.to_string_lossy();
        if lossy == "--legacy-probe-dir" {
            let value = iter.next().ok_or_else(|| {
                ConfigError("--legacy-probe-dir requires a directory path".to_owned())
            })?;
            if value.is_empty() {
                return Err(ConfigError(
                    "--legacy-probe-dir must not be empty".to_owned(),
                ));
            }
            probe_dir = Some(PathBuf::from(value));
        } else if let Some(rest) = lossy.strip_prefix("--legacy-probe-dir=") {
            if rest.is_empty() {
                return Err(ConfigError(
                    "--legacy-probe-dir must not be empty".to_owned(),
                ));
            }
            probe_dir = Some(PathBuf::from(rest));
        }
    }
    Ok(probe_dir)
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
        let v2_data_dir = get_var(STORAGE_V2_DIR_ENV)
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
        let icon_cache_config = IconCacheConfig::from_env();
        let legacy_probe_dir = get_var("NETQMON_LEGACY_PROBE_DIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            public_addr,
            internal_addr,
            ui_listener,
            ui_dist_dir,
            enrollment_token,
            database_path,
            storage_backend,
            v2_data_dir,
            clickhouse_config,
            classifier_socket,
            geo_directory,
            mac_dataset_path,
            mac_dataset_source_url,
            icon_cache_config,
            legacy_probe_dir,
        })
    }

    #[cfg_attr(not(feature = "storage-v2"), allow(dead_code))]
    fn resolved_v2_data_dir(&self) -> PathBuf {
        self.v2_data_dir
            .clone()
            .unwrap_or_else(|| default_v2_data_dir(&self.database_path))
    }
}

#[cfg_attr(not(feature = "storage-v2"), allow(dead_code))]
fn default_v2_data_dir(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_owned();
    path.push(".v2");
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
            if config.v2_data_dir.is_some() {
                return Err(ConfigError(format!(
                    "{STORAGE_V2_DIR_ENV} is only valid with the V2 backend"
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
        StorageBackendMode::V2 => {
            #[cfg(not(feature = "storage-v2"))]
            {
                return Err(ConfigError(format!(
                    "{STORAGE_BACKEND_ENV}={DEFAULT_STORAGE_BACKEND} requires building netqmon-collector with the default `storage-v2` feature; rebuild with `storage-v2` or set {STORAGE_BACKEND_ENV}={STORAGE_BACKEND_CLICKHOUSE}"
                ))
                .into());
            }
            #[cfg(feature = "storage-v2")]
            {
                let v2_dir = config.resolved_v2_data_dir();
                if v2_dir == config.database_path {
                    return Err(ConfigError(format!(
                        "{STORAGE_V2_DIR_ENV} ({}) must be a separate directory from NETQMON_COLLECTOR_DATABASE_PATH ({})",
                        v2_dir.display(),
                        config.database_path.display()
                    ))
                    .into());
                }
                if v2_dir.exists() && !v2_dir.is_dir() {
                    return Err(ConfigError(format!(
                        "{STORAGE_V2_DIR_ENV} ({}) exists and is not a directory",
                        v2_dir.display()
                    ))
                    .into());
                }
                Storage::sqlite(open_sqlite_for_collector(
                    &config.database_path,
                    config.legacy_probe_dir.as_deref(),
                )?)
            }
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
        config.icon_cache_config,
        policy_service,
        flow_sample_matching_enabled,
    )
    .map_err(|err| ConfigError(format!("failed to initialize collector state: {err}")))?;

    #[cfg(feature = "storage-v2")]
    let state = if config.storage_backend == StorageBackendMode::V2 {
        let dir = config.resolved_v2_data_dir();
        tracing::info!(
            control_plane_db = %config.database_path.display(),
            v2_data_dir = %dir.display(),
            "initializing V2 storage backend"
        );
        state.with_v2_traffic(&dir)?
    } else {
        state
    };

    Ok(state)
}

#[cfg(feature = "storage-v2")]
fn open_sqlite_for_collector(
    database_path: &Path,
    legacy_probe_dir: Option<&Path>,
) -> Result<SqliteStorage, ConfigError> {
    if let Some(parent) = database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| ConfigError(format!("failed to create SQLite directory: {err}")))?;
    }
    SqliteStorage::open_control_plane_with_probe_dir(database_path, legacy_probe_dir).map_err(|err| {
        tracing::error!(
            path = %database_path.display(),
            error = %err,
            "refusing to start V2 storage on incompatible SQLite database; use a clean directory for V2 or deploy the previous V1 release to roll back"
        );
        ConfigError(format!(
            "{err} V1 SQLite traffic storage has been removed; use a clean directory for V2 or deploy the previous V1 release against your unmodified V1 backup."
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

#[derive(Clone)]
struct CollectorState {
    enrollment_token_hash: [u8; 32],
    inner: Arc<Mutex<CollectorInner>>,
    processing: Arc<Mutex<()>>,
    query_storage: Option<Arc<Mutex<Storage>>>,
    #[cfg(feature = "storage-v2")]
    v2_queries: Option<Arc<Mutex<query_api::store::StoreQueries>>>,
    query_classifier: ClassifierHandle,
    query_geo: Arc<RwLock<Arc<dyn GeoProvider>>>,
    summary_pages: query_api::summary_cache::SummaryPageCache,
    icon_service: Arc<IconService>,
    sampling: Arc<dpi::SamplingService>,
    license: Arc<license::LicenseCoordinator>,
    policy_service: Arc<PolicyService>,
    policy_hub: PolicyHub,
    #[cfg(all(test, feature = "storage-v2"))]
    _test_v2_dir: Option<Arc<tempfile::TempDir>>,
}

impl CollectorState {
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
        #[cfg(feature = "storage-v2")]
        let state = state
            .with_v2_traffic(&default_v2_data_dir(database_path))
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        Ok(state)
    }

    #[cfg(all(test, feature = "storage-v2"))]
    fn open_v2(
        enrollment_token: &str,
        database_path: &Path,
        v2_dir: &Path,
    ) -> Result<Self, Box<dyn Error>> {
        let sqlite = open_sqlite_for_collector(database_path, None)?;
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
        state.with_v2_traffic(v2_dir)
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
        #[cfg(feature = "storage-v2")]
        let state = {
            let temp_dir = tempfile::tempdir().map_err(|_| rusqlite::Error::InvalidQuery)?;
            let mut state = state
                .with_v2_traffic(temp_dir.path())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            state._test_v2_dir = Some(Arc::new(temp_dir));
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
        let query_storage = storage
            .query_reader()?
            .map(|reader| Arc::new(Mutex::new(reader)));
        let query_classifier = classifier.clone();
        let query_geo = Arc::new(RwLock::new(Arc::clone(&geo_provider)));
        let inner = Arc::new(Mutex::new(CollectorInner {
            gateway,
            storage,
            #[cfg(feature = "storage-v2")]
            v2_traffic: None,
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
            realtime: RealtimeEngine::default(),
            accepted_batches: 0,
            dedupe_hits: 0,
            traffic_bytes: 0,
        }));
        let policy_hub = PolicyHub::new();
        let processing = Arc::new(Mutex::new(()));
        let callback_processing = Arc::clone(&processing);
        let weak = Arc::downgrade(&inner);
        let callback_policy_hub = policy_hub.clone();
        let summary_pages = query_api::summary_cache::SummaryPageCache::new();
        let callback_summary_pages = summary_pages.clone();
        let sampling = Arc::new(dpi::SamplingService::new(
            !cfg!(test) && flow_sample_matching_enabled,
            dpi::default_engine(),
            signature_matcher,
            move |cached| {
                if let Some(inner) = weak.upgrade() {
                    let processing_guard = callback_processing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let result =
                        process_sample(&inner, &cached, &processing_guard, &callback_summary_pages);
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
            enrollment_token_hash: hash_token(enrollment_token),
            inner,
            processing,
            query_storage,
            #[cfg(feature = "storage-v2")]
            v2_queries: None,
            query_classifier,
            query_geo,
            summary_pages,
            icon_service: Arc::new(IconService::new(icon_cache_config)),
            sampling,
            license,
            policy_service,
            policy_hub,
            #[cfg(all(test, feature = "storage-v2"))]
            _test_v2_dir: None,
        })
    }

    #[cfg(feature = "storage-v2")]
    fn with_v2_traffic(mut self, dir: &Path) -> Result<Self, Box<dyn Error>> {
        // Production callers have already passed the guard in open_sqlite_for_collector.
        std::fs::create_dir_all(dir)?;
        let parent = dir
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
        let v2 = Arc::new(Mutex::new(query_api::store::StoreQueries::open(dir)?));
        self.lock().v2_traffic = Some(Arc::clone(&v2));
        self.v2_queries = Some(v2);
        Ok(self)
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
                inner.gateway = Some(GatewayCredential {
                    gateway_id: record.id.clone(),
                    agent_token_hash,
                });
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
        inner.gateway = Some(GatewayCredential {
            gateway_id: gateway_id.clone(),
            agent_token_hash,
        });
        inner
            .realtime
            .gateway_status(&gateway_id, "enrolled", now_ms);
        Ok(Enrollment {
            gateway_id,
            agent_token,
        })
    }

    fn authenticate(&self, token: &str) -> Option<String> {
        let inner = self.lock();
        inner.gateway.as_ref().and_then(|gateway| {
            bool::from(gateway.agent_token_hash.ct_eq(&hash_token(token)))
                .then(|| gateway.gateway_id.clone())
        })
    }

    fn accept_batch(
        &self,
        batch: &TelemetryBatch,
    ) -> Result<BatchDisposition, TelemetryIngestError> {
        // Serialize writer-side caches without holding the query/state mutex
        // while classifier IPC is in flight.
        let processing_guard = self
            .processing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut work, domains) = {
            let mut inner = self.lock();
            inner.dns_domains.observe(batch);
            let domains = resolve_batch_domains(&inner.storage, batch)?;
            (ClassificationWork::take(&mut inner), domains)
        };
        let analyses = self.sampling.lookup_batch(batch);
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
                        batch,
                        &analyses,
                        &domains,
                    )?
                } else {
                    let inner = self.lock();
                    resolve_evicted_dns_domains(
                        &inner.storage,
                        &work.dns_domains,
                        batch,
                        &analyses,
                        &domains,
                    )?
                }
            } else {
                vec![None; batch.flows.len()]
            };
            work.favicon_endpoints
                .observe_results(&work.classifier, batch);
            let attributions = classify_resolved_batch(
                &work.classifier,
                work.geo_provider.as_ref(),
                &mut work.service_bindings,
                &work.dns_domains,
                &mut work.favicon_endpoints,
                batch,
                &analyses,
                false,
                &domains,
                &recent_dns_domains,
                Some(&mut work.classification_cache),
            )?;
            let mut supplemental_evidence =
                DeviceIdentifier::destination_evidence(&work.classifier, batch, &attributions);
            for (mac, evidence) in DeviceIdentifier::discovery_evidence(
                &work.classifier,
                &batch.device_discovery_observations,
            ) {
                supplemental_evidence
                    .entry(mac)
                    .or_default()
                    .extend(evidence);
            }
            let mut effective_batch = batch.clone();
            for flow in &batch.flows {
                if supplemental_evidence.contains_key(&flow.client_mac)
                    && matches!(flow.client_ip.len(), 4 | 16)
                    && !effective_batch
                        .device_observations
                        .iter()
                        .any(|item| item.mac == flow.client_mac)
                {
                    effective_batch.device_observations.push(
                        netqmon_protocol::v1::DeviceObservation {
                            mac: flow.client_mac.clone(),
                            ip: flow.client_ip.clone(),
                            last_seen_unix_ms: flow.last_seen_unix_ms,
                            ..Default::default()
                        },
                    );
                }
            }
            for discovery in &batch.device_discovery_observations {
                if discovery.mac.len() != 6 || !matches!(discovery.ip.len(), 4 | 16) {
                    continue;
                }
                if effective_batch
                    .device_observations
                    .iter()
                    .any(|item| item.mac == discovery.mac && item.ip == discovery.ip)
                {
                    continue;
                }
                effective_batch
                    .device_observations
                    .push(netqmon_protocol::v1::DeviceObservation {
                        mac: discovery.mac.clone(),
                        ip: discovery.ip.clone(),
                        hostname: discovery.hostname.clone(),
                        last_seen_unix_ms: discovery.observed_at_unix_ms,
                        dhcp: None,
                    });
            }
            let historical_evidence = {
                let inner = self.lock();
                let mut historical_evidence = std::collections::HashMap::new();
                for observation in &effective_batch.device_observations {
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
            let device_identities = work.device_identifier.identify_batch(
                &work.classifier,
                &effective_batch.device_observations,
                &historical_evidence,
                &supplemental_evidence,
            );
            Ok((effective_batch, attributions, device_identities))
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
                self.summary_pages.invalidate();
                inner
                    .policy_flow_contexts
                    .observe(batch, std::time::Instant::now());
                ready_samples = {
                    let CollectorInner {
                        policy_flow_contexts,
                        pending_flow_samples,
                        ..
                    } = &mut *inner;
                    pending_flow_samples.take_ready(policy_flow_contexts, std::time::Instant::now())
                };
                self.sampling.observe_telemetry(batch);
                let observed_at = if batch.sent_at == 0 {
                    unix_time_ms()
                } else {
                    batch.sent_at
                };
                let received_at = unix_time_ms();
                inner
                    .realtime
                    .update(batch, &attributions, observed_at, received_at);
                inner.accepted_batches = inner.accepted_batches.saturating_add(1);
                inner.traffic_bytes =
                    batch.flows.iter().fold(inner.traffic_bytes, |total, flow| {
                        total
                            .saturating_add(flow.upload_bytes)
                            .saturating_add(flow.download_bytes)
                    });
                let requests = inner
                    .favicon_endpoints
                    .schedule(batch, &attributions, observed_at);
                inner.pending_probe_requests.extend(requests);
                Ok(BatchDisposition::Accepted)
            }
        };
        if matches!(&result, Ok(BatchDisposition::Accepted)) {
            drop(inner);
            for sample in ready_samples {
                match process_sample(&self.inner, &sample, &processing_guard, &self.summary_pages) {
                    Ok(mut decisions) => late_sample_decisions.append(&mut decisions),
                    Err(error) => {
                        tracing::warn!(%error, "deferred sample classification update failed");
                        self.lock()
                            .pending_flow_samples
                            .defer(sample, std::time::Instant::now());
                    }
                }
            }
            queue_policy_flow_decisions(&self.policy_hub, batch, &attributions);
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

    fn run_maintenance(&self, retention: bool) -> Result<bool, StorageError> {
        self.run_maintenance_at(retention, unix_time_ms())
    }

    fn run_maintenance_at(&self, retention: bool, now: u64) -> Result<bool, StorageError> {
        let mut inner = self.lock();
        #[cfg(feature = "storage-v2")]
        if let Some(v2) = inner.v2_traffic.clone() {
            let policy = inner.storage.load_retention_policy()?;
            v2.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .backend
                .maintain_retention(
                    now,
                    netqmon_storage::engine::TrafficRetention {
                        minute_days: policy.minute_days,
                        hour_days: policy.hour_days,
                        day_days: policy.day_days,
                    },
                    policy.flow_sessions_days,
                )
                .map_err(StorageError::V2)?;
            self.summary_pages.invalidate();
            return match &mut inner.storage {
                Storage::Sqlite(sqlite) if retention => sqlite
                    .prune_v2_dns(
                        now,
                        policy.dns_days,
                        sqlite_retention_budget().max_rows_per_batch,
                    )
                    .map_err(Into::into),
                _ => Ok(true),
            };
        }
        if retention {
            let policy = inner.storage.load_retention_policy()?;
            inner.storage.run_retention(now, policy)?;
            self.summary_pages.invalidate();
        } else {
            inner.storage.roll_up_hour_and_day(now)?;
        }
        Ok(true)
    }

    fn maybe_checkpoint_sqlite_wal(&self) {
        self.checkpoint_sqlite_wal_if_larger_than(sqlite_wal_truncate_threshold_bytes());
    }

    fn checkpoint_sqlite_wal_if_larger_than(&self, threshold_bytes: u64) {
        if threshold_bytes == 0 {
            return;
        }
        // Copy the path while holding the Collector mutex, then open and run
        // the checkpoint after the guard has been dropped. This keeps TRUNCATE
        // checkpoint work off the ingestion critical section.
        let path = { self.lock().storage.database_file_path() };
        let Some(path) = path else {
            return;
        };
        match SqliteStorage::checkpoint_wal_if_larger_than(&path, threshold_bytes) {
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
        self.lock().realtime.snapshot()
    }

    fn realtime_subscription(
        &self,
    ) -> (
        Arc<RealtimeSnapshot>,
        tokio::sync::broadcast::Receiver<RealtimeEvent>,
    ) {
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

impl ClassificationWork {
    fn take(inner: &mut CollectorInner) -> Self {
        Self {
            classifier: inner.classifier.clone(),
            geo_provider: Arc::clone(&inner.geo_provider),
            device_identifier: inner.device_identifier.clone(),
            classification_cache: std::mem::take(&mut inner.classification_cache),
            service_bindings: std::mem::take(&mut inner.service_bindings),
            dns_domains: std::mem::take(&mut inner.dns_domains),
            favicon_endpoints: std::mem::take(&mut inner.favicon_endpoints),
        }
    }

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
    #[cfg(feature = "storage-v2")]
    v2_traffic: Option<Arc<Mutex<query_api::store::StoreQueries>>>,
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
        #[cfg(feature = "storage-v2")]
        if let (Some(v2), Storage::Sqlite(sqlite)) = (&self.v2_traffic, &mut self.storage) {
            let mut v2 = v2.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            return sqlite.persist_v2_batch(
                &mut v2.backend,
                batch,
                attributions,
                device_identities,
                received_at,
            );
        }
        self.storage
            .persist_classified_batch(batch, attributions, device_identities, received_at)
    }

    fn reclassify_sample(
        &mut self,
        gateway: &str,
        flow: &netqmon_protocol::v1::FlowDelta,
        attribution: &FlowAttribution,
    ) -> Result<(), StorageError> {
        #[cfg(feature = "storage-v2")]
        if let Some(v2) = &self.v2_traffic {
            let mut v2 = v2.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
                v2.backend
                    .reclassify_flow(gateway, &flow, attribution, observed_at)
                    .map_err(StorageError::V2)?;
            }
            return Ok(());
        }
        self.storage.reclassify_flow(gateway, flow, attribution)
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ServiceBindingKey {
    ip: IpAddr,
    protocol: u8,
    port: u16,
}

#[derive(Clone, Debug)]
struct FaviconEndpointIdentity {
    application_id: String,
    organization_id: String,
    traffic_class: String,
    evidence_json: String,
    expires_at: u64,
}

#[derive(Debug)]
struct FaviconEndpointCache {
    identities: HashMap<ServiceBindingKey, FaviconEndpointIdentity>,
    outstanding: HashMap<String, (ServiceBindingKey, u64)>,
    last_requested: HashMap<ServiceBindingKey, u64>,
    generation: Option<CacheGeneration>,
    next_request: u64,
    ttl_ms: u64,
    retry_ms: u64,
}

impl Default for FaviconEndpointCache {
    fn default() -> Self {
        Self {
            identities: HashMap::new(),
            outstanding: HashMap::new(),
            last_requested: HashMap::new(),
            generation: None,
            next_request: 0,
            ttl_ms: 24 * 60 * 60 * 1_000,
            retry_ms: 6 * 60 * 60 * 1_000,
        }
    }
}

impl FaviconEndpointCache {
    fn observe_generation(&mut self, ctx: Option<&RuleContext>) {
        let Some(ctx) = ctx else { return };
        let next = CacheGeneration::from_context(ctx);
        if self.generation.as_ref() != Some(&next) {
            self.identities.clear();
            self.outstanding.clear();
            self.last_requested.clear();
            self.generation = Some(next);
        }
    }

    fn observe_results(&mut self, classifier: &ClassifierHandle, batch: &TelemetryBatch) {
        let now = if batch.sent_at == 0 {
            unix_time_ms()
        } else {
            batch.sent_at
        };
        self.expire(now);
        for result in &batch.probe_results {
            let Some((requested_key, _)) = self.outstanding.remove(&result.request_id) else {
                continue;
            };
            let Some(ProbeOutcome::Favicon(favicon)) = result.outcome.as_ref() else {
                continue;
            };
            let Some(ip) = decode_ip(&favicon.target_ip) else {
                continue;
            };
            let Ok(port) = u16::try_from(favicon.port) else {
                continue;
            };
            let key = ServiceBindingKey {
                ip,
                protocol: 6,
                port,
            };
            if key != requested_key || result.status != "ok" {
                continue;
            }
            let mut matches = favicon
                .sha256
                .iter()
                .filter_map(|digest| classifier.classify_favicon_sha256(digest).ok())
                .filter(|classification| classification.application.is_some())
                .collect::<Vec<_>>();
            matches.sort_by(|left, right| {
                left.application
                    .as_ref()
                    .map(|value| &value.id)
                    .cmp(&right.application.as_ref().map(|value| &value.id))
            });
            matches.dedup_by(|left, right| {
                left.application.as_ref().map(|value| &value.id)
                    == right.application.as_ref().map(|value| &value.id)
            });
            if matches.len() != 1 {
                self.identities.remove(&key);
                continue;
            }
            let classification = matches.pop().expect("one favicon classification");
            let application_id = classification.application.expect("matched application").id;
            let organization_id = classification
                .organization
                .expect("matched organization")
                .id;
            let traffic_class = classification
                .traffic_class
                .expect("matched traffic class")
                .id;
            let evidence_json = serde_json::to_string(
                &classification
                    .evidence
                    .iter()
                    .map(|evidence| {
                        json!({
                            "type": evidence.evidence_type,
                            "value": evidence.value,
                            "source": evidence.source,
                            "weight": evidence.weight,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".to_owned());
            self.identities.insert(
                key,
                FaviconEndpointIdentity {
                    application_id,
                    organization_id,
                    traffic_class,
                    evidence_json,
                    expires_at: now.saturating_add(self.ttl_ms),
                },
            );
        }
    }

    fn schedule(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        now: u64,
    ) -> Vec<ProbeRequest> {
        self.expire(now);
        let mut requests = Vec::new();
        for (flow, attribution) in batch.flows.iter().zip(attributions) {
            if requests.len() >= 8 || flow.protocol != 6 || attribution.application_id != "unknown"
            {
                continue;
            }
            let Some(ip) = decode_ip(&flow.remote_ip).filter(|ip| is_private_endpoint(*ip)) else {
                continue;
            };
            let Ok(port) = u16::try_from(flow.remote_port) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let key = ServiceBindingKey {
                ip,
                protocol: 6,
                port,
            };
            if self.identities.contains_key(&key)
                || self
                    .outstanding
                    .values()
                    .any(|(pending, _)| pending == &key)
                || self
                    .last_requested
                    .get(&key)
                    .is_some_and(|last| last.saturating_add(self.retry_ms) > now)
            {
                continue;
            }
            self.next_request = self.next_request.saturating_add(1);
            let request_id = format!("{}-{}", batch.sequence, self.next_request);
            self.outstanding
                .insert(request_id.clone(), (key.clone(), now));
            self.last_requested.insert(key, now);
            requests.push(ProbeRequest {
                request_id,
                target: Some(ProbeTarget::Favicon(FaviconProbe {
                    target_ip: flow.remote_ip.clone(),
                    port: flow.remote_port,
                })),
            });
        }
        requests
    }

    fn identity(&self, key: &ServiceBindingKey, now: u64) -> Option<&FaviconEndpointIdentity> {
        self.identities
            .get(key)
            .filter(|identity| identity.expires_at > now)
    }

    fn expire(&mut self, now: u64) {
        self.identities
            .retain(|_, identity| identity.expires_at > now);
        self.outstanding
            .retain(|_, (_, requested)| requested.saturating_add(self.retry_ms) > now);
        self.last_requested
            .retain(|_, requested| requested.saturating_add(self.retry_ms) > now);
    }
}

#[derive(Clone, Debug)]
struct ServiceBinding {
    attribution: FlowAttribution,
    source: String,
    last_seen: u64,
    expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheGeneration {
    instance_id: String,
    rule_generation: u64,
    entitlement_epoch: u64,
}

impl CacheGeneration {
    fn from_context(ctx: &RuleContext) -> Self {
        Self {
            instance_id: ctx.instance_id.clone(),
            rule_generation: ctx.rule_generation,
            entitlement_epoch: ctx.entitlement_epoch,
        }
    }

    fn matches_context(&self, context: &RuleContext) -> bool {
        self.instance_id == context.instance_id
            && self.rule_generation == context.rule_generation
            && self.entitlement_epoch == context.entitlement_epoch
    }
}

#[derive(Debug)]
struct ServiceBindingCache {
    entries: HashMap<ServiceBindingKey, ServiceBinding>,
    generation: Option<CacheGeneration>,
    ttl_ms: u64,
    max_entries: usize,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct DnsDomainKey {
    gateway_id: Arc<str>,
    client_ip: Vec<u8>,
    answer_ip: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsDomainValue {
    domain: String,
    observed_at: u64,
}

const DNS_DOMAIN_CACHE_MAX_ENTRIES: usize = 100_000;

/// Short-lived DNS history used only when an encrypted flow has no usable SNI.
///
/// A DNS answer may expire while a QUIC/TLS connection keeps its endpoint
/// alive. Keeping the exact client/answer pair briefly gives the classifier a
/// real domain without falling back to an IP-prefix or CDN-wide guess.
#[derive(Debug)]
struct DnsDomainCache {
    entries: HashMap<DnsDomainKey, DnsDomainValue>,
    ttl_ms: u64,
    max_entries: usize,
    // Highest observation time removed under capacity pressure. While this
    // window may still be live, cache misses must consult persisted history.
    evicted_until: Option<u64>,
    // A conservative lower bound. Updating the oldest entry can leave it
    // stale, but it must never exceed any live entry's observed_at.
    oldest_observed_at: Option<u64>,
}

impl Default for DnsDomainCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            ttl_ms: 6 * 60 * 60 * 1_000,
            max_entries: DNS_DOMAIN_CACHE_MAX_ENTRIES,
            evicted_until: None,
            oldest_observed_at: None,
        }
    }
}

impl DnsDomainCache {
    fn observe(&mut self, batch: &TelemetryBatch) {
        let mut gateway_id: Option<Arc<str>> = None;
        for observation in &batch.dns_observations {
            if observation.domain.is_empty() || observation.answer_ip.is_empty() {
                continue;
            }
            // Every DNS observation in a batch belongs to the same Gateway.
            // Share that identifier across its cache keys instead of
            // allocating one owned String per client/answer pair. Allocate
            // lazily because most telemetry batches have no DNS observations.
            let gateway_id =
                Arc::clone(gateway_id.get_or_insert_with(|| Arc::from(batch.gateway_id.as_str())));
            let key = DnsDomainKey {
                gateway_id,
                client_ip: observation.client_ip.clone(),
                answer_ip: observation.answer_ip.clone(),
            };
            let observed_at = observation.observed_at_unix_ms;
            match self.entries.get_mut(&key) {
                Some(value) if value.observed_at <= observed_at => {
                    value.domain.clone_from(&observation.domain);
                    value.observed_at = observed_at;
                }
                Some(_) => {}
                None => {
                    let max_entries = self.max_entries.max(1);
                    if self.entries.len() >= max_entries
                        && let Some((evicted, evicted_at)) = self
                            .entries
                            .iter()
                            .next()
                            .map(|(key, value)| (key.clone(), value.observed_at))
                    {
                        self.entries.remove(&evicted);
                        self.evicted_until = Some(
                            self.evicted_until
                                .map_or(evicted_at.saturating_add(self.ttl_ms), |until| {
                                    until.max(evicted_at.saturating_add(self.ttl_ms))
                                }),
                        );
                    }
                    self.oldest_observed_at = Some(
                        self.oldest_observed_at
                            .map_or(observed_at, |oldest| oldest.min(observed_at)),
                    );
                    self.entries.insert(
                        key,
                        DnsDomainValue {
                            domain: observation.domain.clone(),
                            observed_at,
                        },
                    );
                }
            }
        }
        let oldest = batch.sent_at.saturating_sub(self.ttl_ms);
        if self.oldest_observed_at.is_some_and(|seen| seen < oldest) {
            let mut next_oldest: Option<u64> = None;
            self.entries.retain(|_, value| {
                if value.observed_at < oldest {
                    return false;
                }
                next_oldest =
                    Some(next_oldest.map_or(value.observed_at, |seen| seen.min(value.observed_at)));
                true
            });
            self.oldest_observed_at = next_oldest;
        }
        if self
            .evicted_until
            .is_some_and(|until| batch.sent_at > until)
        {
            self.evicted_until = None;
        }
    }

    fn has_live_evicted_history(&self) -> bool {
        self.evicted_until.is_some()
    }

    fn resolve(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> Option<&str> {
        self.entries
            .get(&DnsDomainKey {
                gateway_id: Arc::from(gateway_id),
                client_ip: client_ip.to_vec(),
                answer_ip: answer_ip.to_vec(),
            })
            .filter(|value| {
                value.observed_at <= at_ms && at_ms.saturating_sub(value.observed_at) <= self.ttl_ms
            })
            .map(|value| value.domain.as_str())
    }
}

impl Default for ServiceBindingCache {
    fn default() -> Self {
        let ttl_seconds = env::var("NETQMON_SERVICE_BINDING_TTL_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(900);
        let max_entries = env::var("NETQMON_SERVICE_BINDING_MAX_ENTRIES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(4_096);
        Self {
            entries: HashMap::new(),
            generation: None,
            ttl_ms: ttl_seconds.saturating_mul(1_000),
            max_entries,
        }
    }
}

impl ServiceBindingCache {
    fn observe_generation(&mut self, ctx: Option<&RuleContext>) {
        let Some(ctx) = ctx else { return };
        let next = CacheGeneration::from_context(ctx);
        if self.generation.as_ref() != Some(&next) {
            self.entries.clear();
            self.generation = Some(next);
        }
    }

    fn apply(
        &mut self,
        key: ServiceBindingKey,
        _client_ip: Option<IpAddr>,
        observed_at: u64,
        attribution: &mut FlowAttribution,
    ) {
        self.entries
            .retain(|_, binding| binding.expires_at > observed_at);
        let strong_self_host = attribution.application_id != "unknown"
            && attribution.application_confidence >= 0.9
            && attribution_has_evidence(attribution, "self_host_application");
        // HTTP(S) reverse proxies commonly multiplex many applications on one
        // socket, so they are never eligible for endpoint-wide reuse.
        let multiplexed_port = matches!(key.port, 80 | 443);
        if strong_self_host && !multiplexed_port {
            if self.entries.get(&key).is_some_and(|binding| {
                binding.attribution.application_id != attribution.application_id
            }) {
                self.entries.remove(&key);
                return;
            }
            let source = attribution
                .reason
                .split_once(':')
                .map_or("classifier", |(source, _)| source)
                .to_owned();
            self.entries.insert(
                key,
                ServiceBinding {
                    attribution: attribution.clone(),
                    source,
                    last_seen: observed_at,
                    expires_at: observed_at.saturating_add(self.ttl_ms),
                },
            );
            self.enforce_bound();
            return;
        }
        if attribution.application_confidence >= 0.9 || multiplexed_port {
            return;
        }
        let Some(binding) = self.entries.get_mut(&key) else {
            return;
        };
        let domain = attribution.domain.clone();
        let mut bound = binding.attribution.clone();
        bound.domain = domain;
        bound.reason = format!(
            "service_binding:{}:{}/{}",
            key.ip,
            if key.protocol == 17 { "udp" } else { "tcp" },
            key.port
        );
        bound.evidence_json = append_evidence(
            &bound.evidence_json,
            json!({
                "type": "service_binding",
                "value": format!("{}:{}/{}", key.ip, key.protocol, key.port),
                "source": binding.source,
                "weight": bound.application_confidence,
                "last_seen": binding.last_seen,
                "expires_at": binding.expires_at,
            }),
        );
        *attribution = bound;
        binding.last_seen = observed_at;
        binding.expires_at = observed_at.saturating_add(self.ttl_ms);
    }

    fn enforce_bound(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, binding)| binding.last_seen)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

fn attribution_has_evidence(attribution: &FlowAttribution, evidence_type: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(&attribution.evidence_json)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(|value| value.as_str()) == Some(evidence_type)
            })
        })
}

fn append_evidence(existing: &str, evidence: serde_json::Value) -> String {
    let mut items = serde_json::from_str::<Vec<serde_json::Value>>(existing).unwrap_or_default();
    items.push(evidence);
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_owned())
}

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

#[allow(clippy::too_many_lines)]
#[cfg(test)]
fn classify_batch(
    storage: &Storage,
    classifier: &ClassifierHandle,
    geo_provider: &dyn GeoProvider,
    service_bindings: &mut ServiceBindingCache,
    dns_domains: &DnsDomainCache,
    favicon_endpoints: &mut FaviconEndpointCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    fail_open_on_classifier_error: bool,
) -> Result<Vec<FlowAttribution>, TelemetryIngestError> {
    let domains = resolve_batch_domains(storage, batch)?;
    classify_resolved_batch(
        classifier,
        geo_provider,
        service_bindings,
        dns_domains,
        favicon_endpoints,
        batch,
        analyses,
        fail_open_on_classifier_error,
        &domains,
        &vec![None; batch.flows.len()],
        None,
    )
}

fn resolve_batch_domains(
    storage: &Storage,
    batch: &TelemetryBatch,
) -> Result<Vec<Option<String>>, StorageError> {
    let mut cached: HashMap<_, Option<String>> = HashMap::new();
    batch
        .flows
        .iter()
        .map(|flow| {
            let at = if flow.last_seen_unix_ms == 0 {
                batch.sent_at
            } else {
                flow.last_seen_unix_ms
            };
            if let Some(domain) = resolve_batch_domain(batch, &flow.client_ip, &flow.remote_ip, at)
            {
                return Ok(Some(domain.to_owned()));
            }
            let key = (&flow.client_ip, &flow.remote_ip, at);
            if let Some(domain) = cached.get(&key) {
                return Ok(domain.clone());
            }
            let domain =
                storage.resolve_domain(&batch.gateway_id, &flow.client_ip, &flow.remote_ip, at)?;
            cached.insert(key, domain.clone());
            Ok(domain)
        })
        .collect()
}

fn resolve_evicted_dns_domains(
    storage: &Storage,
    dns_domains: &DnsDomainCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    domains: &[Option<String>],
) -> Result<Vec<Option<String>>, StorageError> {
    let mut result = vec![None; batch.flows.len()];
    if !dns_domains.has_live_evicted_history() {
        return Ok(result);
    }
    let mut flow_lookup_ids = vec![None; batch.flows.len()];
    let mut lookup_ids: HashMap<(Vec<u8>, Vec<u8>, u64, u64), usize> = HashMap::new();
    let mut lookups = Vec::new();
    for (index, flow) in batch.flows.iter().enumerate() {
        if domains.get(index).is_some_and(Option::is_some) {
            continue;
        }
        let dpi_result = analyses
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|analysis| analysis.dpi.as_ref());
        if dpi_result
            .and_then(|dpi| dpi.metadata.get("hostname"))
            .is_some_and(|hostname| !hostname.is_empty())
        {
            continue;
        }
        let encrypted = dpi_result
            .is_some_and(|dpi| matches!(dpi.protocol.as_str(), "tls" | "quic"))
            || (flow.protocol == 17 && flow.remote_port == 443);
        if !encrypted
            || dns_domains
                .resolve(
                    &batch.gateway_id,
                    &flow.client_ip,
                    &flow.remote_ip,
                    if flow.last_seen_unix_ms == 0 {
                        batch.sent_at
                    } else {
                        flow.last_seen_unix_ms
                    },
                )
                .is_some()
        {
            continue;
        }
        let at_ms = if flow.last_seen_unix_ms == 0 {
            batch.sent_at
        } else {
            flow.last_seen_unix_ms
        };
        let not_before_ms = at_ms
            .saturating_sub(dns_domains.ttl_ms)
            .max(batch.sent_at.saturating_sub(dns_domains.ttl_ms));
        let key = (
            flow.client_ip.clone(),
            flow.remote_ip.clone(),
            at_ms,
            not_before_ms,
        );
        let lookup_id = if let Some(lookup_id) = lookup_ids.get(&key).copied() {
            lookup_id
        } else {
            let lookup_id = lookups.len();
            lookups.push(RecentDomainLookup {
                client_ip: &flow.client_ip,
                answer_ip: &flow.remote_ip,
                at_ms,
                not_before_ms,
            });
            lookup_ids.insert(key, lookup_id);
            lookup_id
        };
        flow_lookup_ids[index] = Some(lookup_id);
    }
    if lookups.is_empty() {
        return Ok(result);
    }

    let mut wanted_endpoints: HashSet<(Vec<u8>, Vec<u8>)> = lookups
        .iter()
        .map(|lookup| (lookup.client_ip.to_vec(), lookup.answer_ip.to_vec()))
        .collect();
    let mut batch_observations: HashMap<(Vec<u8>, Vec<u8>), Vec<(u64, usize)>> =
        HashMap::with_capacity(wanted_endpoints.len());
    for (index, observation) in batch.dns_observations.iter().enumerate() {
        let endpoint = (observation.client_ip.clone(), observation.answer_ip.clone());
        if !observation.domain.is_empty()
            && !observation.answer_ip.is_empty()
            && (wanted_endpoints.contains(&endpoint) || batch_observations.contains_key(&endpoint))
        {
            wanted_endpoints.remove(&endpoint);
            batch_observations
                .entry(endpoint)
                .or_default()
                .push((observation.observed_at_unix_ms, index));
        }
    }
    for observations in batch_observations.values_mut() {
        observations.sort_unstable_by(|(left_at, left_index), (right_at, right_index)| {
            right_at
                .cmp(left_at)
                .then_with(|| right_index.cmp(left_index))
        });
    }

    let recent_domains = storage.resolve_recent_domains(&batch.gateway_id, &lookups)?;
    for (index, lookup_id) in flow_lookup_ids.into_iter().enumerate() {
        let Some(lookup_id) = lookup_id else {
            continue;
        };
        let lookup = &lookups[lookup_id];
        let endpoint = (lookup.client_ip.to_vec(), lookup.answer_ip.to_vec());
        let batch_recent = batch_observations.get(&endpoint).and_then(|observations| {
            let observation_index =
                observations.partition_point(|(observed_at, _)| *observed_at > lookup.at_ms);
            observations
                .get(observation_index)
                .and_then(|(observed_at, index)| {
                    (*observed_at >= lookup.not_before_ms)
                        .then(|| (batch.dns_observations[*index].domain.clone(), *observed_at))
                })
        });
        let stored_recent = recent_domains[lookup_id].clone();
        result[index] = match (stored_recent, batch_recent) {
            (Some(stored), Some(current)) if current.1 >= stored.1 => Some(current.0),
            (Some(stored), _) => Some(stored.0),
            (None, Some(current)) => Some(current.0),
            (None, None) => None,
        };
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn classify_resolved_batch(
    classifier: &ClassifierHandle,
    geo_provider: &dyn GeoProvider,
    service_bindings: &mut ServiceBindingCache,
    dns_domains: &DnsDomainCache,
    favicon_endpoints: &mut FaviconEndpointCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    fail_open_on_classifier_error: bool,
    domains: &[Option<String>],
    recent_dns_domains: &[Option<String>],
    mut classification_cache: Option<&mut ClassificationCache>,
) -> Result<Vec<FlowAttribution>, TelemetryIngestError> {
    // Requires classifierd protocol v2 with `domain_only` support (paired release
    // with netqmon-cloud; no runtime downgrade). Calls `classify_many` /
    // `classify_requests`, which chunk batches exceeding 1024 entries into
    // 1024-entry IPC requests to match classifierd's `MAX_BATCH_ENTRIES`.
    let flow_count = batch.flows.len();
    if flow_count == 0 {
        return Ok(Vec::new());
    }

    let remote_asns = lookup_batch_remote_asns(geo_provider, batch);
    let mut observed_at = Vec::with_capacity(flow_count);
    let mut resolved_domains = Vec::with_capacity(flow_count);
    let mut dpi_results = Vec::with_capacity(flow_count);
    let mut signature_matches_per_flow = Vec::with_capacity(flow_count);
    let mut ambiguous_signature_ids_per_flow = Vec::with_capacity(flow_count);
    let mut remote_ips = Vec::with_capacity(flow_count);

    for (index, flow) in batch.flows.iter().enumerate() {
        let flow_observed_at = if flow.last_seen_unix_ms == 0 {
            batch.sent_at
        } else {
            flow.last_seen_unix_ms
        };
        observed_at.push(flow_observed_at);

        let dpi_result = analyses
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|analysis| analysis.dpi.as_ref());
        dpi_results.push(dpi_result);

        let signature_matches = analyses
            .get(index)
            .and_then(Option::as_ref)
            .map(|analysis| analysis.signatures.clone())
            .unwrap_or_default();
        ambiguous_signature_ids_per_flow
            .push(ambiguous_signature_application_ids(&signature_matches));
        signature_matches_per_flow.push(signature_matches);

        let mut domain = domains.get(index).cloned().flatten();
        if domain.is_none() {
            domain = dpi_result
                .and_then(|r| r.metadata.get("hostname"))
                .filter(|host| !host.is_empty())
                .cloned();
        }
        if domain.is_none() {
            let encrypted = dpi_result
                .is_some_and(|result| matches!(result.protocol.as_str(), "tls" | "quic"))
                || (flow.protocol == 17 && flow.remote_port == 443);
            if encrypted {
                domain = dns_domains
                    .resolve(
                        &batch.gateway_id,
                        &flow.client_ip,
                        &flow.remote_ip,
                        flow_observed_at,
                    )
                    .map(str::to_owned)
                    .or_else(|| recent_dns_domains.get(index).cloned().flatten());
            }
        }
        resolved_domains.push(domain);
        remote_ips.push(decode_ip(&flow.remote_ip));
    }

    let hostnames: Vec<_> = dpi_results
        .iter()
        .map(|result| {
            result
                .and_then(|result| result.metadata.get("hostname"))
                .map(String::as_str)
        })
        .collect();
    let mut inputs: Vec<Option<ClassificationInput<'_>>> = Vec::with_capacity(flow_count);
    let mut cache_keys = vec![None; flow_count];
    let mut live: Vec<usize> = Vec::with_capacity(flow_count);
    let mut classifications = vec![ClassificationResult::default(); flow_count];
    let mut classifier_available = vec![false; flow_count];
    let mut use_hostname = vec![false; flow_count];
    let mut cache_hits = 0;
    let mut hit_generation = None;
    let lookup_at = classification_cache.as_ref().map(|cache| cache.now());
    let gateway_id = lookup_at.map(|_| Arc::<str>::from(batch.gateway_id.as_str()));
    if let Some(cache) = classification_cache.as_deref_mut() {
        cache.observe_generation(classifier.rule_context().as_ref());
    }

    for index in 0..flow_count {
        let Some(remote_ip) = remote_ips[index] else {
            inputs.push(None);
            continue;
        };
        let flow = &batch.flows[index];
        let dpi_result = dpi_results[index];
        let input = ClassificationInput {
            domain: resolved_domains[index].as_deref(),
            remote_ip,
            remote_asn: remote_asns
                .get(&remote_ip)
                .copied()
                .and_then(BatchAsnLookup::asn),
            remote_port: u16::try_from(flow.remote_port).unwrap_or(0),
            protocol: u8::try_from(flow.protocol).unwrap_or(0),
            dpi: dpi_result.map(|result| DpiEvidence {
                protocol: &result.protocol,
                application_protocol: result
                    .metadata
                    .get("application_protocol")
                    .map(String::as_str),
                source: &result.source,
                confidence: result.confidence,
            }),
            signatures: signature_matches_per_flow[index].clone(),
        };
        if let (Some(cache), Some(gateway_id)) = (classification_cache.as_deref_mut(), &gateway_id)
        {
            cache_keys[index] = ClassificationKey::new(
                gateway_id,
                flow,
                &input,
                domains.get(index).and_then(|domain| domain.as_deref()),
                hostnames[index],
            );
            if let Some(key) = &cache_keys[index]
                && let Some((result, selected_hostname)) = cache.get(key, classifier)
            {
                classifications[index] = result;
                use_hostname[index] = selected_hostname;
                cache_hits += 1;
                if hit_generation.is_none() {
                    hit_generation = cache.generation();
                }
                inputs.push(None);
                continue;
            }
        }
        inputs.push(Some(input));
        live.push(index);
    }

    // Round 1: batch the flows without a final cached classification.
    let mut batch_context = None;
    if !live.is_empty() {
        let round1_inputs: Vec<ClassificationInput<'_>> = live
            .iter()
            .map(|&index| inputs[index].clone().expect("live index has input"))
            .collect();
        let (results, context) = classifier.classify_many_with_context(&round1_inputs);
        batch_context = context;
        if !classifier.is_ready() && !fail_open_on_classifier_error {
            if let Some(error) = results
                .iter()
                .find_map(|result| result.as_ref().err().cloned())
            {
                let context = classifier.rule_context();
                service_bindings.observe_generation(context.as_ref());
                favicon_endpoints.observe_generation(context.as_ref());
                if let Some(cache) = classification_cache.as_deref_mut() {
                    cache.discard_hits(cache_hits);
                    cache.clear();
                    cache.observe_generation(context.as_ref());
                }
                return Err(TelemetryIngestError::ClassifierUnavailable(error));
            }
        }
        for (&index, result) in live.iter().zip(results) {
            match result {
                Ok(classification) => {
                    classifications[index] = classification;
                    classifier_available[index] = true;
                }
                Err(error) => {
                    if classifier.is_ready() {
                        tracing::warn!(
                            %error,
                            flow_index = index,
                            "classifier entry failed; flow attribution fails open"
                        );
                    } else {
                        tracing::debug!(%error, "classifier unavailable; flow attribution fails open");
                    }
                }
            }
        }
    }

    // Round 2: a DNS attribution can be a generic CDN name. Batch all SNI/Host
    // domain-only identity checks and host classifications into a single IPC
    // round (also chunked at 1024 entries when needed), retaining an already
    // matched DNS application.
    let mut host_candidates: Vec<(usize, &str)> = Vec::new();
    for index in 0..flow_count {
        if !classifier_available[index] {
            continue;
        }
        if let Some(hostname) = hostnames[index]
            .filter(|h| !h.is_empty() && resolved_domains[index].as_deref() != Some(*h))
        {
            host_candidates.push((index, hostname));
        }
    }

    if !host_candidates.is_empty() {
        let mut round2_requests = Vec::with_capacity(host_candidates.len() * 3);
        let mut round2_ids = Vec::with_capacity(host_candidates.len() * 3);
        for &(index, hostname) in &host_candidates {
            let base_input = inputs[index].as_ref().expect("available flow has input");
            let host_input = ClassificationInput {
                domain: Some(hostname),
                ..base_input.clone()
            };
            let dns_id = format!("{index}:dns");
            let host_id_key = format!("{index}:host_id");
            let host_key = format!("{index}:host");
            round2_requests.push(base_input.to_request(dns_id.clone(), true));
            round2_ids.push(dns_id);
            round2_requests.push(host_input.to_request(host_id_key.clone(), true));
            round2_ids.push(host_id_key);
            round2_requests.push(host_input.to_request(host_key.clone(), false));
            round2_ids.push(host_key);
        }

        let (round2_results, context) = classifier.classify_requests_with_context(round2_requests);
        if context != batch_context {
            batch_context = None;
        }
        #[derive(Default)]
        struct HostProbeResults {
            dns: Option<Result<ClassificationResult, String>>,
            host_id: Option<Result<ClassificationResult, String>>,
            host: Option<Result<ClassificationResult, String>>,
        }
        let mut by_flow: HashMap<usize, HostProbeResults> =
            HashMap::with_capacity(host_candidates.len());
        for (entry_id, result) in round2_ids.into_iter().zip(round2_results) {
            if let Some((prefix, kind)) = entry_id.split_once(':')
                && let Ok(index) = prefix.parse::<usize>()
            {
                let slot = by_flow.entry(index).or_default();
                match kind {
                    "dns" => slot.dns = Some(result),
                    "host_id" => slot.host_id = Some(result),
                    "host" => slot.host = Some(result),
                    _ => {}
                }
            }
        }

        for (index, _) in host_candidates {
            let Some(probe) = by_flow.remove(&index) else {
                classifier_available[index] = false;
                continue;
            };
            match (probe.dns, probe.host_id, probe.host) {
                (Some(Ok(dns_identity)), Some(Ok(host_identity)), Some(Ok(host_result))) => {
                    if dns_identity.application.is_none() && host_identity.application.is_some() {
                        classifications[index] = host_result;
                        use_hostname[index] = true;
                    }
                }
                (dns_res, host_id_res, host_res) => {
                    classifier_available[index] = false;
                    if let Some(Err(error)) = [dns_res, host_id_res, host_res]
                        .into_iter()
                        .flatten()
                        .find(|result| result.is_err())
                    {
                        tracing::warn!(
                            %error,
                            flow_index = index,
                            "classifier unavailable for DPI hostname; keeping first-round attribution"
                        );
                    }
                }
            }
        }
    }

    // A long batch can cross the next probe deadline after looking up hits.
    let hits_still_valid = cache_hits == 0
        || classification_cache
            .as_deref_mut()
            .is_some_and(|cache| cache.validate_generation(classifier));
    let observed_context = classifier.rule_context();
    service_bindings.observe_generation(observed_context.as_ref());
    favicon_endpoints.observe_generation(observed_context.as_ref());
    if let (Some(cache), Some(now)) = (classification_cache, lookup_at) {
        let consistent_batch = live.is_empty() || batch_context == observed_context;
        let reuse_hits = hits_still_valid
            && consistent_batch
            && hit_generation
                .zip(observed_context.as_ref())
                .is_some_and(|(generation, context)| generation.matches_context(context));
        cache.observe_generation(observed_context.as_ref());
        if cache_hits > 0 && !reuse_hits {
            cache.discard_hits(cache_hits);
            cache.clear();
            // A miss can discover a generation change after this batch found
            // hits. Replay once without cache so those hits cannot escape.
            return classify_resolved_batch(
                classifier,
                geo_provider,
                service_bindings,
                dns_domains,
                favicon_endpoints,
                batch,
                analyses,
                fail_open_on_classifier_error,
                domains,
                recent_dns_domains,
                None,
            );
        }
        if consistent_batch && batch_context.is_some() {
            for index in live {
                if classifier_available[index]
                    && let Some(key) = cache_keys[index].take()
                {
                    cache.insert(
                        key,
                        classifications[index].clone(),
                        use_hostname[index],
                        now,
                    );
                }
            }
        }
        tracing::trace!(stats = ?cache.stats(), "flow classification cache");
    }

    let mut attributions = Vec::with_capacity(flow_count);
    for index in 0..flow_count {
        let domain = if use_hostname[index] {
            hostnames[index].map(str::to_owned)
        } else {
            resolved_domains[index].take()
        };
        let Some(remote_ip) = remote_ips[index] else {
            attributions.push(FlowAttribution {
                domain,
                ..FlowAttribution::default()
            });
            continue;
        };
        let flow = &batch.flows[index];
        let flow_observed_at = observed_at[index];
        let ambiguous_signature_ids = &ambiguous_signature_ids_per_flow[index];
        let ambiguous_signatures = !ambiguous_signature_ids.is_empty();
        let mut classification = std::mem::take(&mut classifications[index]);
        // A single flow can contain multiplexed or colliding application
        // signatures. Choosing the classifier's highest-ranked match would
        // guess which application owns the whole flow, so leave it on the
        // client's default budget and avoid endpoint-cache attribution too.
        if ambiguous_signatures {
            classification.application = None;
            classification.traffic_class = None;
            classification.traffic_role = None;
            classification.evidence.retain(|evidence| {
                !matches!(
                    evidence.evidence_type.as_str(),
                    "payload_signature" | "domain_application"
                )
            });
        }
        let organization_id = classification
            .organization
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let organization_confidence = classification
            .organization
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let application_id = classification
            .application
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let application_confidence = classification
            .application
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let category_id = classification
            .traffic_class
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let traffic_role = classification
            .traffic_role
            .clone()
            .unwrap_or_else(|| "unknown".to_owned());
        let protocol_id = classification
            .protocol
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let protocol_confidence = classification
            .protocol
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let confidence = if application_id != "unknown" {
            application_confidence
        } else if protocol_id != "unknown" {
            protocol_confidence
        } else {
            organization_confidence
        };
        let evidence_json = serde_json::to_string(
            &classification
                .evidence
                .iter()
                .map(|value| {
                    json!({
                        "type": value.evidence_type,
                        "value": value.value,
                        "source": value.source,
                        "weight": value.weight
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".to_owned());
        let mut attribution = FlowAttribution {
            domain,
            organization_id,
            application_id,
            category_id,
            traffic_role,
            protocol_id,
            organization_confidence,
            application_confidence,
            protocol_confidence,
            confidence,
            reason: if ambiguous_signatures {
                format!(
                    "ambiguous_application_signatures:{}",
                    ambiguous_signature_ids.join(",")
                )
            } else {
                classification.evidence.first().map_or_else(
                    || "no matching rule".to_owned(),
                    |value| format!("{}:{}", value.evidence_type, value.value),
                )
            },
            evidence_json,
        };
        if ambiguous_signatures {
            attribution.evidence_json = append_evidence(
                &attribution.evidence_json,
                json!({
                    "type": "ambiguous_application_signatures",
                    "value": ambiguous_signature_ids,
                    "source": "payload_signature",
                    "weight": 0.0
                }),
            );
        }
        let endpoint_key = ServiceBindingKey {
            ip: remote_ip,
            protocol: u8::try_from(flow.protocol).unwrap_or(0),
            port: u16::try_from(flow.remote_port).unwrap_or(0),
        };
        if attribution.application_id == "unknown" && !ambiguous_signatures {
            if let Some(identity) = favicon_endpoints.identity(&endpoint_key, flow_observed_at) {
                attribution
                    .organization_id
                    .clone_from(&identity.organization_id);
                attribution
                    .application_id
                    .clone_from(&identity.application_id);
                attribution.category_id.clone_from(&identity.traffic_class);
                attribution.traffic_role = "server".to_owned();
                attribution.organization_confidence = 1.0;
                attribution.application_confidence = 1.0;
                attribution.confidence = 1.0;
                attribution.reason = format!("favicon_sha256:{}", identity.application_id);
                attribution
                    .evidence_json
                    .clone_from(&identity.evidence_json);
            }
        }
        if !ambiguous_signatures {
            service_bindings.apply(
                endpoint_key,
                decode_ip(&flow.client_ip),
                flow_observed_at,
                &mut attribution,
            );
        }
        attributions.push(attribution);
    }

    Ok(attributions)
}

fn ambiguous_signature_application_ids(
    signatures: &[dpi::SignatureApplicationMatch],
) -> Vec<String> {
    let mut ids = signatures
        .iter()
        .filter(|matched| {
            matched.confidence.is_finite()
                && matched.confidence >= MIN_UNAMBIGUOUS_SIGNATURE_CONFIDENCE
                && !matched.application_id.is_empty()
        })
        .map(|matched| matched.application_id.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ids.sort_unstable();
    if ids.len() > 1 { ids } else { Vec::new() }
}

/// Result of one Geo ASN lookup retained only for a single classification batch.
///
/// Keeping misses and failures distinct ensures a repeatedly observed address never
/// causes repeated provider work, even when its ASN cannot be supplied.
#[derive(Clone, Copy, Debug)]
enum BatchAsnLookup {
    Found(u32),
    Missing,
    Failed,
}

impl BatchAsnLookup {
    const fn asn(self) -> Option<u32> {
        match self {
            Self::Found(asn) => Some(asn),
            Self::Missing | Self::Failed => None,
        }
    }
}

fn lookup_batch_remote_asns(
    geo_provider: &dyn GeoProvider,
    batch: &TelemetryBatch,
) -> HashMap<IpAddr, BatchAsnLookup> {
    if !geo_provider.is_enabled() {
        return HashMap::new();
    }

    let mut lookups = HashMap::new();
    for flow in &batch.flows {
        let Some(remote_ip) = decode_ip(&flow.remote_ip) else {
            continue;
        };
        if lookups.contains_key(&remote_ip) {
            continue;
        }
        let result = match geo_provider.lookup(remote_ip) {
            Ok(Some(record)) => record
                .asn
                .map_or(BatchAsnLookup::Missing, BatchAsnLookup::Found),
            Ok(None) => BatchAsnLookup::Missing,
            Err(error) => {
                tracing::debug!(%error, %remote_ip, "Geo ASN lookup skipped for classification");
                BatchAsnLookup::Failed
            }
        };
        lookups.insert(remote_ip, result);
    }
    lookups
}

fn resolve_batch_domain<'a>(
    batch: &'a TelemetryBatch,
    client_ip: &[u8],
    answer_ip: &[u8],
    at_ms: u64,
) -> Option<&'a str> {
    batch
        .dns_observations
        .iter()
        .filter(|observation| {
            (observation.client_ip == client_ip
                || same_batch_device(batch, client_ip, &observation.client_ip, at_ms))
                && observation.answer_ip == answer_ip
                && observation.observed_at_unix_ms <= at_ms
                && observation
                    .observed_at_unix_ms
                    .saturating_add(u64::from(observation.ttl_seconds).saturating_mul(1_000))
                    > at_ms
        })
        .max_by_key(|observation| observation.observed_at_unix_ms)
        .map(|observation| observation.domain.as_str())
}

// Link DNS across IPv4/IPv6 only when this batch identifies both addresses
// unambiguously by the same MAC. An answer shared by other clients is insufficient.
fn same_batch_device(batch: &TelemetryBatch, left: &[u8], right: &[u8], at_ms: u64) -> bool {
    let owners = |ip: &[u8]| {
        let mut macs = batch
            .device_observations
            .iter()
            .filter(|item| item.ip == ip && item.last_seen_unix_ms.abs_diff(at_ms) <= 300_000)
            .map(|item| item.mac.as_slice())
            .chain(
                batch
                    .flows
                    .iter()
                    .filter(|flow| {
                        flow.client_ip == ip
                            && flow.first_seen_unix_ms <= at_ms
                            && flow.last_seen_unix_ms >= at_ms
                    })
                    .map(|flow| flow.client_mac.as_slice()),
            )
            .filter(|mac| mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|byte| *byte != 0))
            .collect::<Vec<_>>();
        macs.sort_unstable();
        macs.dedup();
        (macs.len() == 1).then(|| macs[0])
    };
    owners(left).is_some_and(|mac| owners(right) == Some(mac))
}

fn decode_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes {
        [a, b, c, d] => Some(Ipv4Addr::new(*a, *b, *c, *d).into()),
        bytes if bytes.len() == 16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

fn is_private_endpoint(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unicast_link_local() || (ip.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn public_router(state: CollectorState) -> Router {
    let router = Router::new()
        .route("/health", get(health))
        .route("/v1/ingest/health", get(health))
        .route("/v1/ingest/enroll", post(enroll))
        .route("/v1/ingest/telemetry", post(telemetry))
        .route("/v1/ingest/samples", post(samples))
        .route("/v1/agent/policies/stream", get(agent_policy_stream));
    #[cfg(test)]
    let router = router.route("/test/slow", get(slow_test_handler));
    router
        .layer(DefaultBodyLimit::disable())
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

async fn agent_policy_stream(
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
            // Register only after the upgrade actually succeeded; a rejected or
            // dropped handshake must not replace a live agent session.
            let session = match state.policy_hub.register(&identity.gateway_id) {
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

fn internal_router(state: CollectorState) -> Router {
    Router::new()
        .route("/internal/health", get(health))
        .route("/internal/realtime/stream", get(realtime_stream))
        .merge(auth::router())
        .merge(icons::router())
        .merge(policy::router())
        .merge(query_api::router())
        .with_state(state)
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RealtimeStreamQuery {
    #[serde(default)]
    status_only: bool,
    #[serde(default)]
    summary: bool,
    #[serde(default)]
    clients: bool,
}

async fn realtime_stream(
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

async fn health() -> &'static str {
    "ok"
}

#[cfg(test)]
async fn slow_test_handler() -> &'static str {
    tokio::time::sleep(Duration::from_millis(100)).await;
    "late"
}

async fn enroll(State(state): State<CollectorState>, body: Bytes) -> Response {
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
struct AgentIdentity {
    gateway_id: String,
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
            let token = bearer_token(&parts.headers)
                .ok_or((StatusCode::UNAUTHORIZED, "missing bearer token"))?;
            let collector = CollectorState::from_ref(state);
            let gateway_id = collector
                .authenticate(token)
                .ok_or((StatusCode::UNAUTHORIZED, "invalid agent token"))?;
            Ok(Self { gateway_id })
        })();
        std::future::ready(result)
    }
}

async fn telemetry(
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
        return error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported content encoding",
        );
    };
    let batch = match decode_telemetry_batch(&body, encoding) {
        Ok(batch) => batch,
        Err(DecodeError::TooLarge) => {
            return error(StatusCode::PAYLOAD_TOO_LARGE, "decoded batch is too large");
        }
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid telemetry batch"),
    };
    if let Err(metadata) = validate_batch_metadata(&batch) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, &metadata.to_string());
    }
    if batch.gateway_id != identity.gateway_id {
        return error(
            StatusCode::FORBIDDEN,
            "gateway_id does not match agent token",
        );
    }
    if batch.flows.len() > MAX_FLOWS_PER_BATCH {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many flows in telemetry batch",
        );
    }
    if batch.device_discovery_observations.len() > MAX_DISCOVERY_OBSERVATIONS_PER_BATCH {
        return error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too many device discovery observations in telemetry batch",
        );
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
        return error(StatusCode::PAYLOAD_TOO_LARGE, "invalid probe results");
    }
    let ingest_started = std::time::Instant::now();
    let disposition = state.accept_batch(&batch);
    let ingest_elapsed = ingest_started.elapsed();
    if ingest_elapsed >= std::time::Duration::from_secs(2) {
        tracing::warn!(
            elapsed_ms = u64::try_from(ingest_elapsed.as_millis()).unwrap_or(u64::MAX),
            flows = batch.flows.len(),
            encoded_bytes = body.len(),
            "slow telemetry batch processing"
        );
    }
    match disposition {
        Ok(BatchDisposition::Accepted) => {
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
        Ok(BatchDisposition::Duplicate) => StatusCode::OK.into_response(),
        Err(TelemetryIngestError::ClassifierUnavailable(classifier_error)) => {
            tracing::debug!(%classifier_error, "deferring telemetry until classifier is ready");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "classifier unavailable; retry telemetry batch",
            )
        }
        Err(TelemetryIngestError::Storage(storage_error)) => {
            tracing::warn!(%storage_error, ?storage_error, "telemetry persistence failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "telemetry persistence failed",
            )
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, message.to_owned()).into_response()
}

fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn random_hex(byte_count: usize) -> Result<String, getrandom::Error> {
    let mut bytes = vec![0; byte_count];
    fill(&mut bytes)?;
    let mut encoded = String::with_capacity(byte_count * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn spawn_realtime_publisher(state: &CollectorState) {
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

#[cfg(feature = "storage-v2")]
fn spawn_endpoint_evidence_maintenance(state: &CollectorState) {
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

fn spawn_maintenance(state: CollectorState, interval: Duration, retention: bool) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let mut backoff = Duration::from_millis(250);
            loop {
                let current = state.clone();
                let started = std::time::Instant::now();
                let result = tokio::task::spawn_blocking(move || {
                    let result = current.run_maintenance(retention);
                    if matches!(&result, Ok(true)) || retention {
                        current.maybe_checkpoint_sqlite_wal();
                    }
                    result
                })
                .await;
                let retry = match result {
                    Ok(Ok(complete)) => {
                        tracing::info!(
                            retention,
                            complete,
                            elapsed_ms = started.elapsed().as_millis(),
                            "storage maintenance completed"
                        );
                        if !complete {
                            backoff = (backoff * 2).min(Duration::from_secs(2));
                        }
                        !complete
                    }
                    Ok(Err(error)) => {
                        let retry = should_retry_maintenance_after_error(retention, &error);
                        tracing::error!(%error, retention, "storage maintenance failed");
                        if retry {
                            backoff = (backoff * 2).min(Duration::from_secs(10));
                        }
                        retry
                    }
                    Err(error) => {
                        tracing::error!(%error, retention, "storage maintenance task failed");
                        retention
                    }
                };
                if !retry {
                    break;
                }
                // Yield between bounded slices without delaying every 500
                // expired flows by a full maintenance interval.
                tokio::time::sleep(if retention {
                    Duration::from_secs(60)
                } else {
                    backoff
                })
                .await;
            }
        }
    });
}

fn schedule_retention_continuation(state: CollectorState) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let current = state.clone();
            match tokio::task::spawn_blocking(move || current.run_maintenance(true)).await {
                Ok(Ok(false)) => {}
                Ok(Ok(true)) => break,
                Ok(Err(error)) => {
                    tracing::error!(%error, "retention continuation failed");
                    break;
                }
                Err(error) => {
                    tracing::error!(%error, "retention continuation task failed");
                    break;
                }
            }
        }
    });
}

fn should_retry_maintenance_after_error(retention: bool, error: &StorageError) -> bool {
    retention
        || matches!(
            error,
            StorageError::Sqlite(rusqlite::Error::SqliteFailure(code, _))
                if matches!(
                    code.code,
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                )
        )
}

/// Keeps a late-starting or restarted dynamically managed classifier visible
/// without placing a health check on the ingestion path. The handle itself
/// enforces the 1–30 second retry circuit; this task merely makes a probe when
/// it becomes eligible and refreshes an existing entitlement after recovery.
fn spawn_classifier_probe(classifier: ClassifierHandle, license: Arc<license::LicenseCoordinator>) {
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

fn spawn_mac_dataset_updates(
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
enum EnrollError {
    GatewayAlreadyEnrolled,
    Random,
    Storage,
}

#[cfg(test)]
mod tests;

fn dpi_enabled_from_env() -> Result<bool, ConfigError> {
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

fn flow_sample_matching_enabled_from_env(dpi_enabled: bool) -> Result<bool, ConfigError> {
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
async fn samples(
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
fn queue_policy_flow_decisions(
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

fn canonical_mac(value: &[u8]) -> Option<String> {
    (value.len() == 6).then(|| {
        value
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

#[cfg(all(test, feature = "storage-v2"))]
fn apply_sample_result(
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

fn sample_batch(cached: &dpi::CachedResult) -> TelemetryBatch {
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

fn process_sample(
    shared: &Arc<Mutex<CollectorInner>>,
    cached: &dpi::CachedResult,
    _processing_guard: &MutexGuard<'_, ()>,
    summary_pages: &query_api::summary_cache::SummaryPageCache,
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
            ClassificationWork::take(&mut inner),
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
        // A late sample can supply a policy verdict even without an explicit
        // policy flow ID, through the flow context's tuple/lifetime match.
        None,
    );
    let mut inner = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    work.restore(&mut inner);
    match classified {
        Ok(attributions) => {
            let decisions = commit_sample_result(&mut inner, cached, &batch, &attributions)?;
            // A late SNI/hostname match can change the domain dimension even
            // when no policy context is waiting for the classification.
            summary_pages.invalidate();
            Ok(decisions)
        }
        Err(TelemetryIngestError::ClassifierUnavailable(error)) => {
            tracing::debug!(%error, "skipping late DPI update while classifier is unavailable");
            Ok(Vec::new())
        }
        Err(TelemetryIngestError::Storage(error)) => Err(error),
    }
}

fn commit_sample_result(
    inner: &mut CollectorInner,
    cached: &dpi::CachedResult,
    batch: &TelemetryBatch,
    attributions: &[FlowAttribution],
) -> Result<Vec<(TelemetryBatch, FlowAttribution)>, StorageError> {
    inner.reclassify_sample(&cached.gateway, &batch.flows[0], &attributions[0])?;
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
