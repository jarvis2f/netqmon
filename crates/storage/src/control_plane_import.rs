//! One-shot import of legacy control-plane metadata into a fresh control-plane database.
//!
//! Collector startup does not run this import. This module provides the implementation
//! behind the `netqmon-migrate` binary for operators who want to seed a new control plane with
//! the non-traffic rows of a legacy V1 database.
//!
//! Only control-plane tables are copied. V1 traffic (`flow_sessions`, `traffic_*`,
//! `flow_rollup_*`), DNS observations, ingest batches, auth sessions, and self-host endpoint
//! evidence are intentionally not migrated.
//!
//! Duplicate primary-key or unique rows are skipped when merging into an existing target.
//! Every other constraint failure (CHECK, NOT NULL, datatype, ...) aborts the import and
//! rolls the copy back instead of being silently skipped; the error surfaces as
//! [`ImportError::Sqlite`] so operators can see the real data-loss cause.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags, params_from_iter};

use crate::control_plane_migrate;
use crate::wal_sidecar_path;

/// Busy timeout applied to both the read-only source connection and the target connection.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Extended SQLite result code `SQLITE_CONSTRAINT_FOREIGNKEY` (787).
const SQLITE_CONSTRAINT_FOREIGNKEY: i32 = 787;

/// Extended SQLite result code `SQLITE_CONSTRAINT_PRIMARYKEY` (1555).
const SQLITE_CONSTRAINT_PRIMARYKEY: i32 = 1555;

/// Extended SQLite result code `SQLITE_CONSTRAINT_UNIQUE` (2067).
const SQLITE_CONSTRAINT_UNIQUE: i32 = 2067;

/// Controls which rows are copied when importing a V1 control plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    /// Copy the `device_evidence` table (default `true`).
    pub include_device_evidence: bool,
    /// Skip rows whose foreign-key targets are missing in the source (default `false`).
    ///
    /// When `false`, the first foreign-key violation aborts the import. Only foreign-key
    /// constraint failures are treated as orphan rows; every other SQLite error still aborts.
    pub skip_orphans: bool,
    /// Append into a target that already contains control-plane rows (default `false`).
    pub merge: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            include_device_evidence: true,
            skip_orphans: false,
            merge: false,
        }
    }
}

/// Per-table counters collected while copying one control-plane table.
#[derive(Clone, Debug, serde::Serialize)]
pub struct TableImport {
    /// SQLite table name that was copied.
    pub table: &'static str,
    /// Number of rows read from the source table.
    pub source_rows: u64,
    /// Number of rows written to the target (`INSERT OR IGNORE` returned one change).
    pub inserted: u64,
    /// Rows ignored because an equivalent row already existed in the target.
    pub skipped_existing: u64,
    /// Rows skipped because a referenced row is missing in the source.
    pub skipped_orphan: u64,
}

/// Result of a control-plane import, including per-table counters.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ImportReport {
    /// Canonicalized source database path.
    pub source: PathBuf,
    /// Canonicalized target database path (or the path that would be written on a dry run).
    pub target: PathBuf,
    /// Whether the copy was rolled back instead of committed.
    pub dry_run: bool,
    /// Per-table counters in copy order.
    pub tables: Vec<TableImport>,
}

/// Errors returned by [`import_control_plane`].
#[derive(Debug)]
pub enum ImportError {
    /// The source database path does not exist.
    SourceMissing,
    /// Source and target resolve to the same file.
    SourceEqualsTarget,
    /// The source is not a legacy V1 database that still contains traffic tables.
    SourceIsNotV1,
    /// The source has a non-empty `-wal` sidecar that must be checkpointed first.
    SourceWalNotEmpty(PathBuf),
    /// The target is a legacy V1 database.
    TargetIsV1,
    /// The target already contains control-plane rows and `merge` was not set.
    TargetNotEmpty,
    /// A SQLite call failed.
    Sqlite(rusqlite::Error),
    /// The target failed its post-import integrity check, or the target is unusable.
    Integrity(String),
    /// A filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceMissing => write!(f, "source database does not exist"),
            Self::SourceEqualsTarget => write!(f, "source and target resolve to the same file"),
            Self::SourceIsNotV1 => write!(
                f,
                "source database is not a legacy V1 database with traffic tables"
            ),
            Self::SourceWalNotEmpty(path) => write!(
                f,
                "source WAL sidecar '{}' is not empty; stop all writers, then run \
                 'PRAGMA wal_checkpoint(TRUNCATE)' with SQLite before importing",
                path.display()
            ),
            Self::TargetIsV1 => write!(f, "target database is a legacy V1 database"),
            Self::TargetNotEmpty => write!(
                f,
                "target control-plane tables already contain rows; pass --merge to append"
            ),
            Self::Sqlite(error) => write!(f, "sqlite error: {error}"),
            Self::Integrity(detail) => write!(f, "integrity check failed: {detail}"),
            Self::Io(error) => write!(f, "i/o error: {error}"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for ImportError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<io::Error> for ImportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Description of one control-plane table: its name and the explicit column order to copy.
struct TableSpec {
    table: &'static str,
    columns: &'static [&'static str],
}

static SITES: TableSpec = TableSpec {
    table: "sites",
    columns: &["id", "name", "created_at"],
};

static GATEWAYS: TableSpec = TableSpec {
    table: "gateways",
    columns: &[
        "id",
        "site_id",
        "name",
        "agent_token_hash",
        "agent_version",
        "arch",
        "kernel_version",
        "openwrt_version",
        "status",
        "last_seen",
        "created_at",
    ],
};

static USERS: TableSpec = TableSpec {
    table: "users",
    columns: &["id", "username", "password_hash", "created_at"],
};

static DEVICES: TableSpec = TableSpec {
    table: "devices",
    columns: &[
        "id",
        "gateway_id",
        "mac",
        "hostname",
        "display_name",
        "vendor",
        "device_type",
        "os_family",
        "model",
        "identity_confidence",
        "identity_evidence_json",
        "vendor_confidence",
        "device_type_confidence",
        "os_confidence",
        "model_confidence",
        "private_mac",
        "first_seen",
        "last_seen",
        "device_type_override",
    ],
};

static DEVICE_ADDRESSES: TableSpec = TableSpec {
    table: "device_addresses",
    columns: &[
        "device_id",
        "ip",
        "ip_version",
        "first_seen",
        "last_seen",
        "application_id",
        "application_confidence",
        "application_source",
        "application_last_seen",
    ],
};

static DEVICE_EVIDENCE: TableSpec = TableSpec {
    table: "device_evidence",
    columns: &[
        "gateway_id",
        "mac",
        "source",
        "field",
        "value",
        "confidence",
        "first_seen",
        "last_seen",
        "hit_count",
        "metadata_json",
    ],
};

static SETTINGS: TableSpec = TableSpec {
    table: "settings",
    columns: &["key", "value", "updated_at"],
};

/// Tables considered when checking whether a target already contains data.
const WHITELIST: [&str; 7] = [
    "sites",
    "gateways",
    "users",
    "devices",
    "device_addresses",
    "device_evidence",
    "settings",
];

/// Copies the legacy control-plane rows of `source` into `target`.
///
/// The source is opened read-only and is never modified. With `dry_run` set, the rows are
/// written inside a temporary workspace and the copy is rolled back, so the target is left
/// untouched.
///
/// # Errors
///
/// Returns [`ImportError::SourceMissing`] when `source` does not exist,
/// [`ImportError::SourceEqualsTarget`] when both paths resolve to the same file,
/// [`ImportError::SourceWalNotEmpty`] when the source has a non-empty `-wal` sidecar,
/// [`ImportError::SourceIsNotV1`] when the source is not a legacy V1 traffic database,
/// [`ImportError::TargetIsV1`] when the target is a legacy V1 database,
/// [`ImportError::TargetNotEmpty`] when the target already has rows and `merge` is unset,
/// [`ImportError::Sqlite`] for SQLite failures (including orphan rows unless
/// `skip_orphans` is set), [`ImportError::Integrity`] when the target fails
/// `PRAGMA integrity_check`, and [`ImportError::Io`] for filesystem failures.
#[must_use = "the import must be inspected for its per-table report and errors"]
pub fn import_control_plane(
    source: &Path,
    target: &Path,
    options: &ImportOptions,
    dry_run: bool,
) -> Result<ImportReport, ImportError> {
    if !source.exists() {
        return Err(ImportError::SourceMissing);
    }
    let source_path = fs::canonicalize(source)?;
    let target_path = canonicalize_target(target)?;
    if source_path == target_path {
        return Err(ImportError::SourceEqualsTarget);
    }
    reject_non_empty_source_wal(source)?;
    if !database_has_v1_traffic_schema(&source_path)? {
        return Err(ImportError::SourceIsNotV1);
    }
    if target_path.exists() {
        if target_path.is_dir() {
            return Err(ImportError::Integrity(format!(
                "target '{}' is a directory",
                target.display()
            )));
        }
        if fs::metadata(&target_path)?.len() > 0 && database_has_v1_traffic_schema(&target_path)? {
            return Err(ImportError::TargetIsV1);
        }
    }

    let source_connection = open_source(&source_path)?;

    let (target_connection, _dry_run_dir) = if dry_run {
        reject_non_empty_target(&target_path, options.merge)?;
        let directory = tempfile::Builder::new()
            .prefix("netqmon-migrate-")
            .tempdir()?;
        let workspace = fs::canonicalize(directory.path())?.join("target.db");
        let connection = open_target(&workspace)?;
        (connection, Some(directory))
    } else {
        let connection = open_target(&target_path)?;
        if !options.merge && target_has_rows(&connection)? {
            return Err(ImportError::TargetNotEmpty);
        }
        (connection, None)
    };

    control_plane_migrate(&target_connection)?;

    let transaction = target_connection.unchecked_transaction()?;
    let mut tables = Vec::new();
    for spec in table_specs(options.include_device_evidence) {
        tables.push(import_table(
            &source_connection,
            &transaction,
            spec,
            options.skip_orphans,
        )?);
    }
    if dry_run {
        transaction.rollback()?;
    } else {
        transaction.commit()?;
    }

    check_integrity(&target_connection)?;
    checkpoint(&target_connection)?;
    drop(target_connection);
    drop(source_connection);

    Ok(ImportReport {
        source: source_path,
        target: target_path,
        dry_run,
        tables,
    })
}

fn table_specs(include_device_evidence: bool) -> Vec<&'static TableSpec> {
    [&SITES, &GATEWAYS, &USERS, &DEVICES, &DEVICE_ADDRESSES]
        .into_iter()
        .chain(include_device_evidence.then_some(&DEVICE_EVIDENCE))
        .chain([&SETTINGS])
        .collect()
}

fn canonicalize_target(target: &Path) -> Result<PathBuf, ImportError> {
    if target.exists() {
        return Ok(fs::canonicalize(target)?);
    }
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target.file_name().ok_or_else(|| {
        ImportError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target path has no file name",
        ))
    })?;
    Ok(fs::canonicalize(parent)?.join(file_name))
}

fn reject_non_empty_source_wal(source: &Path) -> Result<(), ImportError> {
    let wal = wal_sidecar_path(source);
    match fs::metadata(&wal) {
        Ok(metadata) if metadata.len() > 0 => Err(ImportError::SourceWalNotEmpty(wal)),
        _ => Ok(()),
    }
}

fn reject_non_empty_target(target: &Path, merge: bool) -> Result<(), ImportError> {
    if merge || !target.exists() {
        return Ok(());
    }
    let connection = Connection::open_with_flags(
        target,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    if target_has_rows(&connection)? {
        return Err(ImportError::TargetNotEmpty);
    }
    Ok(())
}

fn database_has_v1_traffic_schema(path: &Path) -> Result<bool, ImportError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|err| ImportError::Integrity(format!("cannot open '{}': {err}", path.display())))?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    let has_v1_table: bool = connection
        .query_row(
            "SELECT EXISTS(
                SELECT 1 FROM sqlite_schema
                WHERE type = 'table' AND (
                    name = 'flow_sessions'
                    OR name LIKE 'traffic_%'
                    OR name LIKE 'flow_rollup_%'
                )
            )",
            [],
            |row| row.get(0),
        )
        .map_err(|err| {
            ImportError::Integrity(format!("cannot inspect '{}': {err}", path.display()))
        })?;
    if has_v1_table {
        return Ok(true);
    }
    let has_control_plane_migrations: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'control_plane_schema_migrations')",
        [],
        |row| row.get(0),
    )?;
    let has_legacy_migrations: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |row| row.get(0),
    )?;
    Ok(!has_control_plane_migrations && has_legacy_migrations)
}

fn open_source(path: &Path) -> Result<Connection, ImportError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "query_only", true)?;
    Ok(connection)
}

fn open_target(path: &Path) -> Result<Connection, ImportError> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(BUSY_TIMEOUT)?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    Ok(connection)
}

fn target_has_rows(connection: &Connection) -> Result<bool, ImportError> {
    for table in WHITELIST {
        let exists: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )?;
        if !exists {
            continue;
        }
        let query = format!("SELECT EXISTS(SELECT 1 FROM \"{table}\")");
        let has_rows: bool = connection.query_row(&query, [], |row| row.get(0))?;
        if has_rows {
            return Ok(true);
        }
    }
    Ok(false)
}

fn import_table(
    source: &Connection,
    target: &Connection,
    spec: &TableSpec,
    skip_orphans: bool,
) -> Result<TableImport, ImportError> {
    let columns = spec.columns.join(", ");
    let placeholders = (1..=spec.columns.len())
        .map(|index| format!("?{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let select_sql = format!("SELECT {columns} FROM {}", spec.table);
    let insert_sql = format!(
        "INSERT INTO {}({columns}) VALUES ({placeholders})",
        spec.table
    );

    let mut select = source.prepare(&select_sql)?;
    let mut insert = target.prepare(&insert_sql)?;
    let mut rows = select.query([])?;

    let mut source_rows = 0_u64;
    let mut inserted = 0_u64;
    let mut skipped_existing = 0_u64;
    let mut skipped_orphan = 0_u64;

    while let Some(row) = rows.next()? {
        source_rows += 1;
        let values = (0..spec.columns.len())
            .map(|index| row.get::<_, Value>(index))
            .collect::<rusqlite::Result<Vec<_>>>()?;
        match insert.execute(params_from_iter(values)) {
            Ok(changed) => {
                if changed == 1 {
                    inserted += 1;
                }
            }
            Err(error) if is_duplicate_key(&error) => skipped_existing += 1,
            Err(error) if skip_orphans && is_foreign_key_violation(&error) => {
                skipped_orphan += 1;
            }
            Err(error) => return Err(ImportError::Sqlite(error)),
        }
    }

    Ok(TableImport {
        table: spec.table,
        source_rows,
        inserted,
        skipped_existing,
        skipped_orphan,
    })
}

fn is_constraint_error(error: &rusqlite::Error, extended_code: i32) -> bool {
    error.sqlite_error_code() == Some(rusqlite::ffi::ErrorCode::ConstraintViolation)
        && error.sqlite_extended_error_code() == Some(extended_code)
}

fn is_duplicate_key(error: &rusqlite::Error) -> bool {
    is_constraint_error(error, SQLITE_CONSTRAINT_PRIMARYKEY)
        || is_constraint_error(error, SQLITE_CONSTRAINT_UNIQUE)
}

fn is_foreign_key_violation(error: &rusqlite::Error) -> bool {
    is_constraint_error(error, SQLITE_CONSTRAINT_FOREIGNKEY)
}

fn check_integrity(connection: &Connection) -> Result<(), ImportError> {
    let result: String = connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if result == "ok" {
        Ok(())
    } else {
        Err(ImportError::Integrity(result))
    }
}

fn checkpoint(connection: &Connection) -> Result<(), ImportError> {
    connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_row| Ok(()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStorage;
    use rusqlite::params;

    #[allow(clippy::too_many_lines)] // The fixture mirrors the full legacy control-plane schema.
    fn create_v1(path: &Path, orphan_address: bool) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);
                 INSERT INTO schema_migrations(version, applied_at) VALUES (17, 1);
                 CREATE TABLE sites(id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL);
                 CREATE TABLE gateways(
                   id TEXT PRIMARY KEY,
                   site_id TEXT NOT NULL REFERENCES sites(id),
                   name TEXT NOT NULL,
                   agent_token_hash BLOB NOT NULL,
                   agent_version TEXT NOT NULL,
                   arch TEXT NOT NULL DEFAULT '',
                   kernel_version TEXT NOT NULL DEFAULT '',
                   openwrt_version TEXT NOT NULL DEFAULT '',
                   status TEXT NOT NULL,
                   last_seen INTEGER NOT NULL,
                   created_at INTEGER NOT NULL
                 );
                 CREATE TABLE users(
                   id TEXT PRIMARY KEY,
                   username TEXT NOT NULL UNIQUE,
                   password_hash TEXT NOT NULL,
                   created_at INTEGER NOT NULL
                 );
                 CREATE TABLE devices(
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   gateway_id TEXT NOT NULL REFERENCES gateways(id),
                   mac BLOB NOT NULL,
                   hostname TEXT,
                   display_name TEXT,
                   vendor TEXT,
                   device_type TEXT,
                   os_family TEXT,
                   model TEXT,
                   identity_confidence TEXT NOT NULL DEFAULT 'unknown',
                   identity_evidence_json TEXT NOT NULL DEFAULT '[]',
                   vendor_confidence REAL NOT NULL DEFAULT 0.0,
                   device_type_confidence REAL NOT NULL DEFAULT 0.0,
                   os_confidence REAL NOT NULL DEFAULT 0.0,
                   model_confidence REAL NOT NULL DEFAULT 0.0,
                   private_mac INTEGER NOT NULL DEFAULT 0,
                   first_seen INTEGER NOT NULL,
                   last_seen INTEGER NOT NULL,
                   device_type_override TEXT,
                   UNIQUE(gateway_id, mac)
                 );
                 CREATE TABLE device_addresses(
                   device_id INTEGER NOT NULL REFERENCES devices(id),
                   ip BLOB NOT NULL,
                   ip_version INTEGER NOT NULL,
                   first_seen INTEGER NOT NULL,
                   last_seen INTEGER NOT NULL,
                   application_id TEXT,
                   application_confidence REAL NOT NULL DEFAULT 0.0,
                   application_source TEXT,
                   application_last_seen INTEGER,
                   PRIMARY KEY(device_id, ip)
                 );
                 CREATE TABLE device_evidence(
                   gateway_id TEXT NOT NULL,
                   mac BLOB NOT NULL,
                   source TEXT NOT NULL,
                   field TEXT NOT NULL,
                   value TEXT NOT NULL,
                   confidence REAL NOT NULL,
                   first_seen INTEGER NOT NULL,
                   last_seen INTEGER NOT NULL,
                   hit_count INTEGER NOT NULL DEFAULT 1,
                   metadata_json TEXT NOT NULL DEFAULT '{}',
                   PRIMARY KEY(gateway_id, mac, source, field, value),
                   FOREIGN KEY(gateway_id, mac) REFERENCES devices(gateway_id, mac)
                 );
                 CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL);
                 CREATE TABLE flow_sessions(id TEXT);",
            )
            .unwrap();

        connection
            .execute("INSERT INTO sites VALUES ('default', 'default', 1000)", [])
            .unwrap();
        connection
            .execute("INSERT INTO sites VALUES ('site-a', 'Site A', 1001)", [])
            .unwrap();
        connection
            .execute(
                "INSERT INTO gateways(
                   id, site_id, name, agent_token_hash, agent_version, arch, kernel_version,
                   openwrt_version, status, last_seen, created_at
                 ) VALUES ('gw-1', 'site-a', 'Gate 1', ?1, '1.2.3', 'x86_64', '6.1', '23.05',
                   'online', 5000, 4000)",
                params![vec![7_u8; 32]],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO users VALUES ('user-1', 'admin', 'hash', 2000)",
                [],
            )
            .unwrap();

        let mac = vec![0x02_u8, 0x00, 0x00, 0x00, 0x00, 0x01];
        if orphan_address {
            connection
                .execute(
                    "INSERT INTO device_addresses VALUES (
                       999, ?1, 4, 3000, 4000, 'app-1', 0.5, 'dns', 4000
                     )",
                    params![vec![192_u8, 168, 1, 10]],
                )
                .unwrap();
        } else {
            connection
                .execute(
                    "INSERT INTO devices(
                       id, gateway_id, mac, hostname, display_name, vendor, device_type,
                       os_family, model, identity_confidence, identity_evidence_json,
                       vendor_confidence, device_type_confidence, os_confidence,
                       model_confidence, private_mac, first_seen, last_seen,
                       device_type_override
                     ) VALUES (7, 'gw-1', ?1, 'printer-host', 'Office Printer', 'Acme',
                       'printer', 'linux', 'X1', 'known', '[]', 0.9, 0.9, 0.8, 0.7, 0,
                       3000, 4000, 'printer')",
                    params![mac],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO device_evidence(
                       gateway_id, mac, source, field, value, confidence, first_seen,
                       last_seen, hit_count, metadata_json
                     ) VALUES ('gw-1', ?1, 'oui', 'vendor', 'Acme', 0.9, 3000, 4000, 2, '{}')",
                    params![mac],
                )
                .unwrap();
            connection
                .execute(
                    "INSERT INTO device_addresses VALUES (
                       7, ?1, 4, 3000, 4000, 'app-1', 0.5, 'dns', 4000
                     )",
                    params![vec![192_u8, 168, 1, 10]],
                )
                .unwrap();
        }

        connection
            .execute("INSERT INTO settings VALUES ('retention', '30', 3000)", [])
            .unwrap();
    }

    fn table<'report>(report: &'report ImportReport, name: &str) -> &'report TableImport {
        report
            .tables
            .iter()
            .find(|table| table.table == name)
            .unwrap_or_else(|| panic!("missing table {name}"))
    }

    fn assert_invariant(report: &ImportReport) {
        for entry in &report.tables {
            assert_eq!(
                entry.source_rows,
                entry.inserted + entry.skipped_existing + entry.skipped_orphan,
                "{} row accounting must balance",
                entry.table
            );
        }
    }

    #[test]
    fn imports_control_plane_rows_into_fresh_target() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        let target = directory.path().join("control.db");
        create_v1(&source, false);

        let report =
            import_control_plane(&source, &target, &ImportOptions::default(), false).unwrap();

        assert!(!report.dry_run);
        assert_invariant(&report);
        assert_eq!(table(&report, "sites").source_rows, 2);
        assert_eq!(table(&report, "sites").inserted, 1);
        assert_eq!(table(&report, "sites").skipped_existing, 1);
        for name in [
            "gateways",
            "users",
            "devices",
            "device_addresses",
            "device_evidence",
            "settings",
        ] {
            assert_eq!(table(&report, name).source_rows, 1, "{name} source rows");
            assert_eq!(table(&report, name).inserted, 1, "{name} inserted");
            assert_eq!(table(&report, name).skipped_existing, 0, "{name} skipped");
        }

        let connection = Connection::open(&target).unwrap();
        let (display_name, device_type_override): (String, String) = connection
            .query_row(
                "SELECT display_name, device_type_override FROM devices WHERE id = 7",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(display_name, "Office Printer");
        assert_eq!(device_type_override, "printer");

        let sequence: i64 = connection
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'devices'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            sequence >= 7,
            "devices autoincrement sequence was {sequence}"
        );

        let (value, application, evidence): (String, String, String) = connection
            .query_row(
                "SELECT (SELECT value FROM settings WHERE key = 'retention'),
                        (SELECT application_id FROM device_addresses WHERE device_id = 7),
                        (SELECT value FROM device_evidence WHERE gateway_id = 'gw-1')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(value, "30");
        assert_eq!(application, "app-1");
        assert_eq!(evidence, "Acme");
        drop(connection);

        SqliteStorage::open_control_plane(&target)
            .expect("open the imported control-plane database");
    }

    #[test]
    fn rejects_non_empty_target_without_merge_and_is_idempotent_with_merge() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        let target = directory.path().join("control.db");
        create_v1(&source, false);

        let initial =
            import_control_plane(&source, &target, &ImportOptions::default(), false).unwrap();
        assert_invariant(&initial);

        let error =
            import_control_plane(&source, &target, &ImportOptions::default(), false).unwrap_err();
        assert!(matches!(error, ImportError::TargetNotEmpty), "{error:?}");

        let merge = ImportOptions {
            merge: true,
            ..ImportOptions::default()
        };
        let report = import_control_plane(&source, &target, &merge, false).unwrap();
        assert_invariant(&report);
        assert_eq!(report.tables.len(), 7);
        for entry in &report.tables {
            assert_eq!(entry.inserted, 0, "{} inserted", entry.table);
            assert_eq!(
                entry.skipped_existing, entry.source_rows,
                "{} skipped",
                entry.table
            );
        }
    }

    #[test]
    fn dry_run_leaves_target_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        let target = directory.path().join("control.db");
        create_v1(&source, false);
        fs::write(&target, b"").unwrap();

        let report =
            import_control_plane(&source, &target, &ImportOptions::default(), true).unwrap();
        assert!(report.dry_run);
        assert_eq!(table(&report, "gateways").inserted, 1);
        assert_eq!(table(&report, "devices").inserted, 1);

        assert_eq!(fs::metadata(&target).unwrap().len(), 0);
        let connection = Connection::open(&target).unwrap();
        let tables: i64 = connection
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type = 'table'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
    }

    #[test]
    fn orphan_rows_fail_by_default_and_can_be_skipped() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        create_v1(&source, true);

        let strict_target = directory.path().join("strict.db");
        let error = import_control_plane(&source, &strict_target, &ImportOptions::default(), false)
            .unwrap_err();
        assert!(matches!(error, ImportError::Sqlite(_)), "{error:?}");

        let skip_target = directory.path().join("skip.db");
        let skip = ImportOptions {
            skip_orphans: true,
            ..ImportOptions::default()
        };
        let report = import_control_plane(&source, &skip_target, &skip, false).unwrap();
        assert_invariant(&report);
        let addresses = table(&report, "device_addresses");
        assert_eq!(addresses.inserted, 0);
        assert_eq!(addresses.skipped_orphan, 1);
        assert_eq!(addresses.skipped_existing, 0);
    }

    #[test]
    fn non_unique_constraint_failure_aborts_instead_of_being_skipped() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        create_v1(&source, false);

        // V1 did not enforce this CHECK, so the source can hold a value the target schema rejects.
        let source_connection = Connection::open(&source).unwrap();
        source_connection
            .execute("UPDATE devices SET private_mac = 2 WHERE id = 7", [])
            .unwrap();
        drop(source_connection);

        let strict_target = directory.path().join("strict.db");
        let error = import_control_plane(&source, &strict_target, &ImportOptions::default(), false)
            .unwrap_err();
        assert!(matches!(&error, ImportError::Sqlite(_)), "{error:?}");
        let message = format!("{error}");
        assert!(message.contains("CHECK"), "{message}");

        let skip_target = directory.path().join("skip.db");
        let skip = ImportOptions {
            skip_orphans: true,
            ..ImportOptions::default()
        };
        let error = import_control_plane(&source, &skip_target, &skip, false).unwrap_err();
        assert!(matches!(&error, ImportError::Sqlite(_)), "{error:?}");
        let message = format!("{error}");
        assert!(message.contains("CHECK"), "{message}");
    }

    #[test]
    fn rejects_source_with_non_empty_wal() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("v1.db");
        let target = directory.path().join("control.db");
        create_v1(&source, false);
        fs::write(wal_sidecar_path(&source), vec![0_u8; 32]).unwrap();

        let error =
            import_control_plane(&source, &target, &ImportOptions::default(), false).unwrap_err();
        match error {
            ImportError::SourceWalNotEmpty(path) => {
                assert_eq!(path, wal_sidecar_path(&source));
            }
            other => panic!("expected SourceWalNotEmpty, got {other:?}"),
        }
    }

    #[test]
    fn rejects_control_plane_only_database_as_source() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("control-source.db");
        let target = directory.path().join("control-target.db");
        {
            SqliteStorage::open_control_plane(&source).unwrap();
        }
        let _ = fs::remove_file(wal_sidecar_path(&source));

        let error =
            import_control_plane(&source, &target, &ImportOptions::default(), false).unwrap_err();
        assert!(matches!(error, ImportError::SourceIsNotV1), "{error:?}");
    }
}
