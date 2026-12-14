use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use tokio::sync::OnceCell;

use super::CachedIcon;
use super::provider::RemoteIconProvider;

const DEFAULT_ICON_CACHE_FILENAME: &str = "icon-cache.db";
const DEFAULT_MAX_BYTES: u64 = 32 * 1024 * 1024;
const DEFAULT_POSITIVE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60 * 60);
const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_MAX_OBJECT_BYTES: usize = 512 * 1024;

const KIND_MISS: i64 = 0;
const KIND_HIT: i64 = 1;

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS icon_cache (
    cache_key TEXT PRIMARY KEY,
    kind INTEGER NOT NULL CHECK (kind IN (0, 1)),
    content_type TEXT,
    payload BLOB,
    weight INTEGER NOT NULL CHECK (weight >= 0),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    access_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_icon_cache_lru
    ON icon_cache (access_seq ASC, cache_key ASC);
CREATE INDEX IF NOT EXISTS idx_icon_cache_expires
    ON icon_cache (expires_at_ms ASC);
";

#[derive(Clone, Debug)]
pub(crate) struct IconCacheConfig {
    pub(crate) db_path: Option<PathBuf>,
    pub(crate) max_bytes: u64,
    pub(crate) positive_ttl: Duration,
    pub(crate) negative_ttl: Duration,
    pub(crate) fetch_timeout: Duration,
    pub(crate) max_object_bytes: usize,
}

impl IconCacheConfig {
    pub(crate) fn from_env_with<F>(get_var: &mut F, database_path: &Path) -> Self
    where
        F: FnMut(&str) -> Option<OsString>,
    {
        let db_path = resolve_icon_cache_path(get_var("NETQMON_ICON_CACHE_PATH"), database_path);
        Self {
            db_path,
            max_bytes: env_u64_with(get_var, "NETQMON_ICON_CACHE_MAX_BYTES")
                .unwrap_or(DEFAULT_MAX_BYTES),
            positive_ttl: Duration::from_secs(
                env_u64_with(get_var, "NETQMON_ICON_CACHE_TTL_SECONDS")
                    .unwrap_or(DEFAULT_POSITIVE_TTL.as_secs()),
            ),
            negative_ttl: Duration::from_secs(
                env_u64_with(get_var, "NETQMON_ICON_NEGATIVE_TTL_SECONDS")
                    .unwrap_or(DEFAULT_NEGATIVE_TTL.as_secs()),
            ),
            fetch_timeout: Duration::from_millis(
                env_u64_with(get_var, "NETQMON_ICON_FETCH_TIMEOUT_MS")
                    .unwrap_or(u64::try_from(DEFAULT_FETCH_TIMEOUT.as_millis()).unwrap_or(3_000)),
            ),
            max_object_bytes: env_u64_with(get_var, "NETQMON_ICON_MAX_OBJECT_BYTES")
                .and_then(|value| usize::try_from(value).ok())
                .unwrap_or(DEFAULT_MAX_OBJECT_BYTES),
        }
    }
}

impl Default for IconCacheConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            max_bytes: DEFAULT_MAX_BYTES,
            positive_ttl: DEFAULT_POSITIVE_TTL,
            negative_ttl: DEFAULT_NEGATIVE_TTL,
            fetch_timeout: DEFAULT_FETCH_TIMEOUT,
            max_object_bytes: DEFAULT_MAX_OBJECT_BYTES,
        }
    }
}

pub(crate) fn default_icon_cache_path(database_path: &Path) -> PathBuf {
    database_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(
            || PathBuf::from(DEFAULT_ICON_CACHE_FILENAME),
            |parent| parent.join(DEFAULT_ICON_CACHE_FILENAME),
        )
}

fn resolve_icon_cache_path(raw: Option<OsString>, database_path: &Path) -> Option<PathBuf> {
    let Some(value) = raw.filter(|value| !value.is_empty()) else {
        return Some(default_icon_cache_path(database_path));
    };
    if let Some(text) = value.to_str() {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Some(default_icon_cache_path(database_path));
        }
        if trimmed.eq_ignore_ascii_case("memory") || trimmed == ":memory:" {
            return None;
        }
        return Some(PathBuf::from(trimmed));
    }
    Some(PathBuf::from(value))
}

type InflightMap = HashMap<String, Arc<OnceCell<CachedIcon>>>;

struct InflightGuard {
    inflight: Arc<Mutex<InflightMap>>,
    key: String,
    cell: Arc<OnceCell<CachedIcon>>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        let mut map = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = map.get(&self.key)
            && Arc::ptr_eq(existing, &self.cell)
            && Arc::strong_count(existing) <= 2
        {
            map.remove(&self.key);
        }
    }
}

struct IconStore {
    conn: Connection,
    next_access_seq: i64,
    disk_backed: bool,
}

impl IconStore {
    fn open(config: &IconCacheConfig) -> Self {
        let Some(path) = config.db_path.as_deref() else {
            return Self::open_in_memory().expect("in-memory icon cache SQLite must open");
        };
        match Self::open_disk(path, config.max_bytes) {
            Ok(store) => {
                tracing::info!(
                    path = %path.display(),
                    max_bytes = config.max_bytes,
                    "opened persistent icon cache"
                );
                store
            }
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %error,
                    "failed to open icon cache database; recreating"
                );
                remove_sqlite_files(path);
                match Self::open_disk(path, config.max_bytes) {
                    Ok(store) => {
                        tracing::info!(
                            path = %path.display(),
                            max_bytes = config.max_bytes,
                            "recreated persistent icon cache"
                        );
                        store
                    }
                    Err(retry_error) => {
                        tracing::warn!(
                            path = %path.display(),
                            error = %retry_error,
                            "icon cache disk persistence unavailable; falling back to in-memory cache"
                        );
                        Self::open_in_memory().expect("in-memory icon cache SQLite must open")
                    }
                }
            }
        }
    }

    fn open_disk(path: &Path, max_bytes: u64) -> Result<Self, String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("create icon cache parent dir: {error}"))?;
        }
        let conn =
            Connection::open(path).map_err(|error| format!("open icon cache sqlite: {error}"))?;
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -1024;",
        )
        .map_err(|error| format!("configure icon cache sqlite pragmas: {error}"))?;
        let mut store = Self::initialize_connection(conn, true)?;
        store
            .prune_and_evict(now_epoch_ms(), max_bytes, None)
            .map_err(|error| format!("prune icon cache on startup: {error}"))?;
        Ok(store)
    }

    fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|error| format!("open in-memory icon cache sqlite: {error}"))?;
        conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA cache_size = -1024;")
            .map_err(|error| format!("configure in-memory icon cache pragmas: {error}"))?;
        Self::initialize_connection(conn, false)
    }

    fn initialize_connection(conn: Connection, disk_backed: bool) -> Result<Self, String> {
        if disk_backed {
            let integrity: String = conn
                .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
                .map_err(|error| format!("icon cache integrity check failed: {error}"))?;
            if !integrity.eq_ignore_ascii_case("ok") {
                return Err(format!("icon cache integrity check returned {integrity}"));
            }
        }
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|error| format!("initialize icon cache schema: {error}"))?;
        let next_access_seq: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(access_seq), 0) FROM icon_cache",
                [],
                |row| row.get(0),
            )
            .map_err(|error| format!("read icon cache access sequence: {error}"))?;
        Ok(Self {
            conn,
            next_access_seq,
            disk_backed,
        })
    }

    fn get(&mut self, key: &str, now_ms: i64) -> rusqlite::Result<Option<CachedIcon>> {
        let row = self
            .conn
            .query_row(
                "SELECT kind, content_type, payload, expires_at_ms
                 FROM icon_cache
                 WHERE cache_key = ?1",
                params![key],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((kind, content_type, payload, expires_at_ms)) = row else {
            return Ok(None);
        };
        if expires_at_ms <= now_ms {
            let _ = self
                .conn
                .execute("DELETE FROM icon_cache WHERE cache_key = ?1", params![key]);
            return Ok(None);
        }
        let icon = match kind {
            KIND_HIT => {
                if let (Some(content_type), Some(payload)) = (content_type, payload) {
                    CachedIcon::Hit {
                        bytes: Bytes::from(payload),
                        content_type,
                    }
                } else {
                    let _ = self
                        .conn
                        .execute("DELETE FROM icon_cache WHERE cache_key = ?1", params![key]);
                    return Ok(None);
                }
            }
            KIND_MISS => CachedIcon::Miss,
            _ => {
                let _ = self
                    .conn
                    .execute("DELETE FROM icon_cache WHERE cache_key = ?1", params![key]);
                return Ok(None);
            }
        };
        self.next_access_seq = self.next_access_seq.saturating_add(1);
        let _ = self.conn.execute(
            "UPDATE icon_cache SET access_seq = ?1 WHERE cache_key = ?2",
            params![self.next_access_seq, key],
        );
        Ok(Some(icon))
    }

    fn put(
        &mut self,
        key: &str,
        icon: &CachedIcon,
        now_ms: i64,
        config: &IconCacheConfig,
    ) -> rusqlite::Result<()> {
        let (kind, content_type, payload, weight_u64, ttl) = match icon {
            CachedIcon::Hit {
                bytes,
                content_type,
            } => (
                KIND_HIT,
                Some(content_type.as_str()),
                Some(bytes.as_ref()),
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                config.positive_ttl,
            ),
            CachedIcon::Miss => (KIND_MISS, None, None, 1_u64, config.negative_ttl),
        };
        let ttl_ms = duration_to_ms(ttl);
        if ttl_ms <= 0 || weight_u64 > config.max_bytes {
            let _ = self
                .conn
                .execute("DELETE FROM icon_cache WHERE cache_key = ?1", params![key]);
            return Ok(());
        }
        let weight = i64::try_from(weight_u64).unwrap_or(i64::MAX);
        let expires_at_ms = now_ms.saturating_add(ttl_ms);
        self.next_access_seq = self.next_access_seq.saturating_add(1);
        let seq = self.next_access_seq;

        let tx = self.conn.transaction()?;
        let mut deleted = tx.execute(
            "DELETE FROM icon_cache WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        tx.execute(
            "INSERT INTO icon_cache (
                 cache_key, kind, content_type, payload, weight,
                 created_at_ms, expires_at_ms, access_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(cache_key) DO UPDATE SET
                 kind = excluded.kind,
                 content_type = excluded.content_type,
                 payload = excluded.payload,
                 weight = excluded.weight,
                 created_at_ms = excluded.created_at_ms,
                 expires_at_ms = excluded.expires_at_ms,
                 access_seq = excluded.access_seq",
            params![
                key,
                kind,
                content_type,
                payload,
                weight,
                now_ms,
                expires_at_ms,
                seq
            ],
        )?;
        deleted += evict_to_capacity_tx(&tx, config.max_bytes, Some(key))?;
        tx.commit()?;
        if self.disk_backed && deleted > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(64);");
        }
        Ok(())
    }

    fn prune_and_evict(
        &mut self,
        now_ms: i64,
        max_bytes: u64,
        keep_key: Option<&str>,
    ) -> rusqlite::Result<()> {
        let tx = self.conn.transaction()?;
        let mut deleted = tx.execute(
            "DELETE FROM icon_cache WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        deleted += evict_to_capacity_tx(&tx, max_bytes, keep_key)?;
        tx.commit()?;
        if self.disk_backed && deleted > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(64);");
        }
        Ok(())
    }

    fn stats(&mut self, now_ms: i64, config: &IconCacheConfig) -> rusqlite::Result<IconCacheStats> {
        let deleted = self.conn.execute(
            "DELETE FROM icon_cache WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        if self.disk_backed && deleted > 0 {
            let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(64);");
        }
        let (entry_count, weighted_size_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(weight), 0) FROM icon_cache",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(IconCacheStats {
            entry_count: u64::try_from(entry_count).unwrap_or(0),
            weighted_size_bytes: u64::try_from(weighted_size_bytes).unwrap_or(0),
            capacity_bytes: config.max_bytes,
            positive_ttl_seconds: config.positive_ttl.as_secs(),
            negative_ttl_seconds: config.negative_ttl.as_secs(),
        })
    }

    fn clear(&mut self, config: &IconCacheConfig) -> rusqlite::Result<IconCacheStats> {
        self.conn.execute("DELETE FROM icon_cache", [])?;
        if self.disk_backed {
            let _ = self
                .conn
                .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);");
        }
        Ok(IconCacheStats {
            entry_count: 0,
            weighted_size_bytes: 0,
            capacity_bytes: config.max_bytes,
            positive_ttl_seconds: config.positive_ttl.as_secs(),
            negative_ttl_seconds: config.negative_ttl.as_secs(),
        })
    }

    #[cfg(test)]
    fn contains_key(&self, key: &str, now_ms: i64) -> rusqlite::Result<bool> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM icon_cache WHERE cache_key = ?1 AND expires_at_ms > ?2",
                params![key, now_ms],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    #[cfg(test)]
    fn touch(&mut self, key: &str, now_ms: i64) -> rusqlite::Result<()> {
        self.next_access_seq = self.next_access_seq.saturating_add(1);
        self.conn.execute(
            "UPDATE icon_cache
             SET access_seq = ?1
             WHERE cache_key = ?2 AND expires_at_ms > ?3",
            params![self.next_access_seq, key, now_ms],
        )?;
        Ok(())
    }
}

fn evict_to_capacity_tx(
    tx: &rusqlite::Transaction<'_>,
    max_bytes: u64,
    keep_key: Option<&str>,
) -> rusqlite::Result<usize> {
    let total_i64: i64 = tx.query_row(
        "SELECT COALESCE(SUM(weight), 0) FROM icon_cache",
        [],
        |row| row.get(0),
    )?;
    let mut total_weight = u64::try_from(total_i64).unwrap_or(0);
    if total_weight <= max_bytes {
        return Ok(0);
    }

    let mut to_evict = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT cache_key, weight
             FROM icon_cache
             ORDER BY access_seq ASC, cache_key ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (candidate_key, weight_i64) = row?;
            if keep_key == Some(candidate_key.as_str()) {
                continue;
            }
            let weight = u64::try_from(weight_i64).unwrap_or(0);
            to_evict.push(candidate_key);
            total_weight = total_weight.saturating_sub(weight);
            if total_weight <= max_bytes {
                break;
            }
        }
    }

    let mut deleted = 0usize;
    if !to_evict.is_empty() {
        let mut delete_stmt = tx.prepare("DELETE FROM icon_cache WHERE cache_key = ?1")?;
        for evicted_key in to_evict {
            deleted += delete_stmt.execute(params![evicted_key])?;
        }
    }
    Ok(deleted)
}

fn remove_sqlite_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(sidecar));
    }
}

#[derive(Clone)]
pub(crate) struct IconCache {
    store: Arc<Mutex<IconStore>>,
    config: Arc<IconCacheConfig>,
    inflight: Arc<Mutex<InflightMap>>,
    generation: Arc<AtomicU64>,
}

#[cfg(test)]
impl IconCache {
    pub(crate) async fn contains_key(&self, key: &str) -> bool {
        let store = Arc::clone(&self.store);
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.contains_key(&key, now_epoch_ms()).unwrap_or(false)
        })
        .await
        .unwrap_or(false)
    }

    pub(crate) async fn touch(&self, key: &str) {
        let store = Arc::clone(&self.store);
        let key = key.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = guard.touch(&key, now_epoch_ms());
        })
        .await;
    }

    pub(crate) fn is_disk_backed(&self) -> bool {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .disk_backed
    }
}

impl IconCache {
    pub(crate) fn new(config: IconCacheConfig) -> Self {
        let store = IconStore::open(&config);
        Self {
            store: Arc::new(Mutex::new(store)),
            config: Arc::new(config),
            inflight: Arc::new(Mutex::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) async fn get_or_fetch(
        &self,
        provider_name: &'static str,
        hostname: &str,
        provider: Arc<dyn RemoteIconProvider>,
    ) -> CachedIcon {
        let key = format!("{provider_name}:{hostname}");
        if let Some(cached) = self.read_store(&key).await {
            return cached;
        }

        let cell = {
            let mut map = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(key.clone())
                    .or_insert_with(|| Arc::new(OnceCell::new())),
            )
        };
        let _guard = InflightGuard {
            inflight: Arc::clone(&self.inflight),
            key: key.clone(),
            cell: Arc::clone(&cell),
        };

        let hostname = hostname.to_owned();
        let max_object_bytes = self.config.max_object_bytes;
        let result = cell
            .get_or_init(|| async move {
                if let Some(cached) = self.read_store(&key).await {
                    return cached;
                }
                let generation = self.generation.load(Ordering::Acquire);
                tracing::debug!(provider = provider_name, domain = %hostname, "icon cache miss");
                let cached = if let Some(icon) = provider.fetch(&hostname, max_object_bytes).await {
                    tracing::debug!(
                        provider = provider_name,
                        domain = %hostname,
                        bytes = icon.bytes.len(),
                        "remote icon fetched"
                    );
                    CachedIcon::Hit {
                        bytes: icon.bytes,
                        content_type: icon.content_type,
                    }
                } else {
                    tracing::debug!(provider = provider_name, domain = %hostname, "remote icon not found");
                    CachedIcon::Miss
                };
                if self.generation.load(Ordering::Acquire) == generation {
                    self.write_store(&key, cached.clone()).await;
                }
                cached
            })
            .await;
        result.clone()
    }

    async fn read_store(&self, key: &str) -> Option<CachedIcon> {
        let store = Arc::clone(&self.store);
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.get(&key, now_epoch_ms()) {
                Ok(icon) => icon,
                Err(error) => {
                    tracing::warn!(key = %key, error = %error, "icon cache read failed");
                    None
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    async fn write_store(&self, key: &str, icon: CachedIcon) {
        let store = Arc::clone(&self.store);
        let config = Arc::clone(&self.config);
        let key = key.to_owned();
        let _ = tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(error) = guard.put(&key, &icon, now_epoch_ms(), &config) {
                tracing::warn!(key = %key, error = %error, "icon cache write failed");
            }
        })
        .await;
    }

    pub(crate) async fn stats(&self) -> IconCacheStats {
        let store = Arc::clone(&self.store);
        let config = Arc::clone(&self.config);
        let fallback = empty_stats(&config);
        tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.stats(now_epoch_ms(), &config) {
                Ok(stats) => stats,
                Err(error) => {
                    tracing::warn!(error = %error, "icon cache stats query failed");
                    empty_stats(&config)
                }
            }
        })
        .await
        .unwrap_or(fallback)
    }

    pub(crate) async fn clear(&self) -> IconCacheStats {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        let store = Arc::clone(&self.store);
        let config = Arc::clone(&self.config);
        let fallback = empty_stats(&config);
        tokio::task::spawn_blocking(move || {
            let mut guard = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.clear(&config) {
                Ok(stats) => stats,
                Err(error) => {
                    tracing::warn!(error = %error, "icon cache clear failed");
                    empty_stats(&config)
                }
            }
        })
        .await
        .unwrap_or(fallback)
    }
}

fn empty_stats(config: &IconCacheConfig) -> IconCacheStats {
    IconCacheStats {
        entry_count: 0,
        weighted_size_bytes: 0,
        capacity_bytes: config.max_bytes,
        positive_ttl_seconds: config.positive_ttl.as_secs(),
        negative_ttl_seconds: config.negative_ttl.as_secs(),
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct IconCacheStats {
    pub(crate) entry_count: u64,
    pub(crate) weighted_size_bytes: u64,
    pub(crate) capacity_bytes: u64,
    pub(crate) positive_ttl_seconds: u64,
    pub(crate) negative_ttl_seconds: u64,
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn duration_to_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn env_u64_with<F>(get_var: &mut F, name: &str) -> Option<u64>
where
    F: FnMut(&str) -> Option<OsString>,
{
    get_var(name)
        .and_then(|value| value.into_string().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
}
