mod buckets;
mod query;
mod stats;

use netqmon_protocol::v1::{QualityAck, QualityBatch};
use rusqlite::{Connection, Error, OptionalExtension, Result, params};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;
const SOFT: u64 = 192 * MIB;
const DETAIL_LIMIT: u64 = 232 * MIB;
const GUARD: u64 = 248 * MIB;
const CONTROL_LIMIT: u64 = 252 * MIB;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const MINUTE: u64 = 60_000;
const LEVELS: [(u64, u64, u64); 4] = [
    (10000, DAY, 0),
    (MINUTE, 7 * DAY, DAY),
    (15 * MINUTE, 30 * DAY, 7 * DAY),
    (HOUR, 90 * DAY, 30 * DAY),
];

#[derive(Debug)]
pub enum IngestError {
    Conflict,
    Pressure,
    Database(Error),
}
impl From<Error> for IngestError {
    fn from(e: Error) -> Self {
        if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
            Self::Pressure
        } else {
            Self::Database(e)
        }
    }
}

pub struct QualityStore {
    db: Connection,
    path: Option<PathBuf>,
}

fn io(e: std::io::Error) -> Error {
    Error::ToSqlConversionFailure(Box::new(e))
}
fn private_file(path: &Path) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(io)?;
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(io)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(Error::InvalidPath(path.to_path_buf()));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io)?;
    }
    #[cfg(not(unix))]
    options.open(path).map_err(io)?;
    Ok(())
}

fn size(path: Option<&Path>, logical: u64) -> Result<u64> {
    let Some(path) = path else { return Ok(0) };
    let mut bytes = fs::metadata(path).map_err(io)?.len().max(logical);
    for suffix in ["-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        match fs::metadata(file) {
            Ok(m) => bytes = bytes.saturating_add(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(io(e)),
        }
    }
    Ok(bytes)
}

// Include pages that will grow the main file at the next checkpoint.
fn within_metric_budget(db: &Connection, path: Option<&Path>) -> Result<bool> {
    if path.is_some() {
        let pages: u64 = db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        return Ok(pages * 4096 < 236 * MIB && size(path, pages * 4096)? < GUARD);
    }
    Ok(true)
}

fn check_growth(db: &Connection, path: Option<&Path>) -> std::result::Result<(), IngestError> {
    within_metric_budget(db, path)?
        .then_some(())
        .ok_or(IngestError::Pressure)
}

// SQLite silently ignores a page_size assignment on an existing WAL database.
fn validate_format(db: &Connection) -> Result<()> {
    if db.query_row(
        "SELECT max(version) FROM quality_schema_migrations",
        [],
        |r| r.get::<_, i64>(0),
    )? != 1
        || db.query_row("PRAGMA page_size", [], |r| r.get::<_, u64>(0))? != 4096
    {
        return Err(Error::InvalidQuery);
    }
    Ok(())
}

impl QualityStore {
    pub fn open(path: &Path) -> Result<Self> {
        let memory = path == Path::new(":memory:");
        if !memory {
            if path.metadata().is_ok_and(|m| m.len() > 0) {
                let existing = Connection::open_with_flags(
                    path,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
                )?;
                if !existing.table_exists(None, "quality_schema_migrations")? {
                    return Err(Error::InvalidPath(path.to_path_buf()));
                }
                validate_format(&existing)?;
            }
            private_file(path)?;
        }
        let mut db = if memory {
            Connection::open_in_memory()?
        } else {
            Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
            )?
        };
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(
            "PRAGMA page_size=4096; PRAGMA auto_vacuum=INCREMENTAL;
 PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
 PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048; PRAGMA max_page_count=61440;
 PRAGMA journal_size_limit=2097152; PRAGMA wal_autocheckpoint=512;",
        )?;
        let tx = db.transaction()?;
        if !tx.table_exists(None, "quality_schema_migrations")? {
            tx.execute_batch(include_str!("../../../../migrations/quality/001.sql"))?;
        }
        validate_format(&tx)?;
        tx.commit()?;
        Ok(Self {
            db,
            path: (!memory).then(|| path.to_owned()),
        })
    }
    pub fn reader(&self) -> Result<Option<Self>> {
        let Some(path) = self.path.as_ref() else {
            return Ok(None);
        };
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.busy_timeout(Duration::from_millis(250))?;
        db.execute_batch(
            "PRAGMA query_only=ON; PRAGMA cache_size=-512; PRAGMA temp_store=MEMORY;",
        )?;
        Ok(Some(Self {
            db,
            path: self.path.clone(),
        }))
    }

    pub fn connection(&self) -> &Connection {
        &self.db
    }
    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.db
    }
    /// Background diagnostics share the metric budget. Never draw on the
    /// space reserved for configuration and health while a reader pins WAL.
    pub fn metric_write_available(&self) -> Result<bool> {
        within_metric_budget(&self.db, self.path.as_deref())
    }

    /// Leave space for checkpoint growth and maintenance under pinned readers.
    pub fn control_write_available(&self) -> Result<bool> {
        let pages: u64 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        Ok(size(self.path.as_deref(), pages.saturating_mul(4096))? < CONTROL_LIMIT)
    }

    pub fn physical_bytes(&self) -> Result<u64> {
        size(self.path.as_deref(), 0)
    }
    pub fn wal_bytes(&self) -> Result<u64> {
        let Some(path) = &self.path else { return Ok(0) };
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        match fs::metadata(wal) {
            Ok(meta) => Ok(meta.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(io(e)),
        }
    }

    pub fn oldest_bucket_ms(&self, gateway: &str, pro: bool) -> Result<Option<u64>> {
        let mut stmt = self.db.prepare_cached(
            "SELECT at_ms FROM quality_bucket
            WHERE gateway_id=? AND dimension=? AND deep=? AND width_ms=? ORDER BY at_ms LIMIT 1",
        )?;
        let mut oldest: Option<u64> = None;
        for dimension in ["target", "interface", "gateway", "client", "application"] {
            for deep in [false, true] {
                if deep && !pro {
                    continue;
                }
                for (width, _, _) in LEVELS {
                    if let Some(at) = stmt
                        .query_row(params![gateway, dimension, deep, width], |row| {
                            row.get::<_, u64>(0)
                        })
                        .optional()?
                    {
                        oldest = Some(oldest.map_or(at, |prev| prev.min(at)));
                    }
                }
            }
        }
        Ok(oldest)
    }
    pub fn backup_existing(source: &Path, destination: &Path) -> Result<()> {
        let db = Connection::open_with_flags(
            source,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        validate_format(&db)?;
        Self {
            db,
            path: Some(source.to_owned()),
        }
        .backup(destination)
    }

    pub fn backup(&self, path: &Path) -> Result<()> {
        let tmp = tempfile::NamedTempFile::new_in(
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
        .map_err(io)?;
        {
            let mut target = Connection::open(tmp.path())?;
            rusqlite::backup::Backup::new(&self.db, &mut target)?.run_to_completion(
                128,
                Duration::from_millis(1),
                None,
            )?;
            if target.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))? != "ok" {
                return Err(Error::InvalidQuery);
            }
        }
        tmp.as_file().sync_all().map_err(io)?;
        tmp.persist_noclobber(path).map_err(|e| io(e.error))?;
        Ok(())
    }

    pub fn ingest(
        &mut self,
        batch: &QualityBatch,
        digest: &[u8],
        allowed: &[bool],
        now_ms: u64,
    ) -> std::result::Result<QualityAck, IngestError> {
        self.ingest_with(batch, digest, allowed, now_ms, |_| Ok(()))
    }
    pub fn ingest_with(
        &mut self,
        batch: &QualityBatch,
        digest: &[u8],
        allowed: &[bool],
        now_ms: u64,
        extra: impl FnOnce(&Connection) -> Result<()>,
    ) -> std::result::Result<QualityAck, IngestError> {
        let bytes = self.physical_bytes()?;
        let path = self.path.as_deref();
        let tx = self.db.transaction()?;
        let gateway = &batch.gateway_id;
        let stream = &batch.stream_id;
        let seq = batch.sequence.to_be_bytes();
        let mut ack = QualityAck {
            gateway_id: gateway.clone(),
            stream_id: stream.clone(),
            sequence: batch.sequence,
            quality_protocol_version: batch.quality_protocol_version,
            license_filtered: 0,
        };
        let receipt = tx
            .query_row(
                "SELECT digest,license_filtered FROM quality_receipts
             WHERE gateway_id=? AND stream_id=? AND sequence=?",
                params![gateway, stream, seq],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((hash, filtered)) = receipt {
            if hash != digest {
                return Err(IngestError::Conflict);
            }
            ack.license_filtered = filtered;
            return Ok(ack);
        }
        if tx
            .prepare(
                "SELECT 1 FROM quality_streams WHERE gateway_id=? AND stream_id=? AND highwater>=?",
            )?
            .exists(params![gateway, stream, seq])?
        {
            return Ok(ack);
        }
        let health_only = batch.observations.is_empty() && batch.health.is_some();
        if bytes >= GUARD && !health_only {
            return Err(IngestError::Pressure);
        }
        for (index, obs) in batch.observations.iter().enumerate() {
            if !allowed.get(index).copied().unwrap_or(false) {
                ack.license_filtered += 1;
                continue;
            }
            buckets::record(&tx, batch, index, obs, now_ms, bytes < DETAIL_LIMIT)?;
            if index % 16 == 15 {
                check_growth(&tx, path)?;
            }
        }
        tx.execute(
            "INSERT INTO quality_streams VALUES(?,?,?,?)
             ON CONFLICT(gateway_id,stream_id) DO UPDATE SET
             highwater=excluded.highwater, ingested_at=excluded.ingested_at",
            params![gateway, stream, seq, now_ms],
        )?;
        tx.execute(
            "INSERT INTO quality_receipts VALUES(?,?,?,?,?,?)",
            params![gateway, stream, seq, digest, ack.license_filtered, now_ms],
        )?;
        extra(&tx)?;
        if health_only {
            let pages: u64 = tx.query_row("PRAGMA page_count", [], |row| row.get(0))?;
            if size(path, pages.saturating_mul(4096))? >= CONTROL_LIMIT {
                return Err(IngestError::Pressure);
            }
        } else {
            check_growth(&tx, path)?;
        }
        tx.commit()?;
        Ok(ack)
    }

    pub fn maintain(&mut self, now_ms: u64) -> Result<()> {
        let bytes = self.physical_bytes()?;
        let pressure = bytes >= SOFT;
        if bytes >= DETAIL_LIMIT {
            // A long-lived reader may pin the WAL. Never spend the control
            // reserve rewriting expired pages while a restart is blocked.
            self.db.busy_timeout(Duration::from_millis(10))?;
            let restart = self
                .db
                .query_row("PRAGMA wal_checkpoint(RESTART)", [], |row| {
                    row.get::<_, i64>(0)
                });
            self.db.busy_timeout(Duration::from_secs(5))?;
            if restart? != 0 {
                return Ok(());
            }
        }
        let start = Instant::now();
        let tx = self.db.transaction()?;
        let mut budget = 500;
        for (table, key, column, age) in [
            (
                "quality_attribution_pending",
                "rowid",
                "observed_at",
                6 * HOUR,
            ),
            (
                "quality_flow_links",
                "gateway_id,stream_id,quality_flow_id",
                "observed_at",
                6 * HOUR,
            ),
            (
                "quality_receipts",
                "gateway_id,stream_id,sequence",
                "ingested_at",
                DAY,
            ),
        ] {
            let sql = format!(
                "DELETE FROM {table} WHERE ({key}) IN
                (SELECT {key} FROM {table} WHERE {column} <= ? ORDER BY {column} LIMIT ?)"
            );
            budget -= tx.execute(&sql, params![now_ms.saturating_sub(age), budget.min(64)])?;
        }
        for (width, base, detail) in LEVELS {
            for dimension in ["client", "application", "gateway", "target", "interface"] {
                let detailed = matches!(dimension, "client" | "application");
                let ttl = if detailed { detail } else { base };
                if ttl == 0 {
                    continue;
                }
                let age = if pressure && detailed {
                    ttl / 4
                } else if bytes >= DETAIL_LIMIT {
                    ttl / 2
                } else {
                    ttl
                };
                while budget > 0 && start.elapsed() < Duration::from_millis(20) {
                    let limit = budget.min(32);
                    let sql="DELETE FROM quality_bucket WHERE (gateway_id,dimension,deep,width_ms,at_ms,id,method,family,path,config_revision) IN
 (SELECT gateway_id,dimension,deep,width_ms,at_ms,id,method,family,path,config_revision FROM quality_bucket
 WHERE dimension=? AND width_ms=? AND at_ms<? ORDER BY at_ms LIMIT ?)";
                    let cutoff = now_ms.saturating_sub(age) / width * width;
                    let n = tx.execute(sql, params![dimension, width, cutoff, limit])?;
                    budget -= n;
                    if n < limit {
                        break;
                    }
                }
            }
        }
        tx.commit()?;
        self.db
            .execute_batch("PRAGMA incremental_vacuum(256); PRAGMA wal_checkpoint(PASSIVE);")?;
        if self.physical_bytes()? >= DETAIL_LIMIT {
            self.db.busy_timeout(Duration::from_millis(10))?;
            let truncated = self.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            self.db.busy_timeout(Duration::from_secs(5))?;
            truncated?;
        }
        Ok(())
    }
}
