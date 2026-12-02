//! Bounded read-only detection of legacy V1 SQLite databases and V2 control-plane initialization.

use std::env;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use rusqlite::{Connection, OpenFlags};

use crate::wal_sidecar_path;

/// Environment variable overriding the directory used for bounded read-only legacy probes.
pub const LEGACY_PROBE_DIR_ENV: &str = "NETQMON_LEGACY_PROBE_DIR";

/// Maximum prefix copied from the main SQLite database file during a bounded probe (960 KiB).
///
/// 960 KiB (`983_040` bytes) is an exact multiple of the maximum SQLite page size (64 KiB) and
/// therefore never splits a page across the bounded prefix boundary.
pub const LEGACY_PROBE_MAX_DB_PREFIX_BYTES: usize = 960 * 1024;

/// Headroom reserved alongside the database prefix inside the private probe directory (4 KiB).
pub const LEGACY_PROBE_TEMP_HEADROOM_BYTES: usize = 4 * 1024;

/// Hard upper bound on temporary disk space used by a single legacy probe (`987_136` bytes < 1 MiB).
pub const LEGACY_PROBE_MAX_TEMP_BYTES: usize =
    LEGACY_PROBE_MAX_DB_PREFIX_BYTES + LEGACY_PROBE_TEMP_HEADROOM_BYTES;

const SQLITE_HEADER_BYTES: usize = 100;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const PROBE_COPY_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const UNIX_ENOSPC: i32 = 28;

const CONTROL_PLANE_INITIAL_MIGRATION: &str =
    include_str!("../../../migrations/sqlite/control_plane/0001_initial.sql");
const CONTROL_PLANE_MIGRATIONS: [(i64, &str); 1] = [(1, CONTROL_PLANE_INITIAL_MIGRATION)];

/// Outcome of probing a SQLite database path in read-only mode for V1 traffic tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyV1Detection {
    /// No legacy V1 traffic database was found (missing file, empty file, or V2 control-plane DB).
    NotV1,
    /// Legacy V1 traffic tables (`traffic_*`, `flow_sessions`, or `flow_rollup_*`) exist.
    V1WithTraffic { tables: Vec<String>, rows: u64 },
    /// A non-empty WAL sidecar exists; startup must fail closed until an operator resolves it.
    RequiresManualConfirmation(String),
    /// An existing file or directory at `db_path` could not be inspected read-only.
    Unreadable(String),
}

/// Fail-closed startup error returned when V2 refuses to open a legacy V1 or unreadable SQLite DB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyV1Error {
    pub path: PathBuf,
    pub detection: LegacyV1Detection,
    pub message: String,
}

impl LegacyV1Error {
    /// Builds a fail-closed error with backup, reset, rollback, and impact guidance.
    #[must_use]
    pub fn new(path: &Path, detection: LegacyV1Detection) -> Self {
        let message = format_legacy_v1_error(path, &detection);
        Self {
            path: path.to_path_buf(),
            detection,
            message,
        }
    }
}

impl fmt::Display for LegacyV1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LegacyV1Error {}

/// Probes a bounded (< 1 MiB) private prefix copy of the database with SQLite `immutable=1`.
///
/// SQLite never opens the original database or its sidecars during the probe.
#[must_use]
pub fn detect_legacy_v1(db_path: impl AsRef<Path>) -> LegacyV1Detection {
    detect_legacy_v1_with_probe_dir(db_path, None)
}

/// Probes a bounded (< 1 MiB) private prefix copy of the database using `probe_dir` when set,
/// otherwise falling back to `NETQMON_LEGACY_PROBE_DIR` or the system temporary directory.
#[must_use]
pub fn detect_legacy_v1_with_probe_dir(
    db_path: impl AsRef<Path>,
    probe_dir: Option<&Path>,
) -> LegacyV1Detection {
    let path = db_path.as_ref();
    match probe_database(path, probe_dir, None) {
        Ok((_, detection, _)) => detection,
        Err(err) => err.into_unreadable(path),
    }
}

pub(crate) fn checked_control_plane_path(
    path: &Path,
    probe_dir: Option<&Path>,
) -> Result<PathBuf, LegacyV1Error> {
    match probe_database(path, probe_dir, None) {
        Ok((resolved, LegacyV1Detection::NotV1, _)) => Ok(resolved),
        Ok((_, detection, _)) => Err(LegacyV1Error::new(path, detection)),
        Err(err) => Err(LegacyV1Error::new(path, err.into_unreadable(path))),
    }
}

#[derive(Debug)]
enum ProbeError {
    NoSpace { temp_root: PathBuf, detail: String },
    SchemaPrefixExceeded { detail: String },
    Unreadable(String),
}

impl ProbeError {
    fn from_io(err: &io::Error, temp_root: Option<&Path>, context: &str) -> Self {
        if is_enospc_io(err) {
            let dir = temp_root.map_or_else(env::temp_dir, Path::to_path_buf);
            return Self::NoSpace {
                temp_root: dir,
                detail: format!("{context}: {err}"),
            };
        }
        Self::Unreadable(format!("{context}: {err}"))
    }

    fn into_unreadable(self, db_path: &Path) -> LegacyV1Detection {
        let display = db_path.display();
        match self {
            Self::NoSpace { temp_root, detail } => LegacyV1Detection::Unreadable(format!(
                "ENOSPC: insufficient temporary space in '{}' for bounded legacy probe of '{display}' \
(requires at most {LEGACY_PROBE_MAX_TEMP_BYTES} bytes, < 1 MiB; {detail})",
                temp_root.display()
            )),
            Self::SchemaPrefixExceeded { detail } => LegacyV1Detection::Unreadable(format!(
                "database '{display}' exceeds bounded probe limit ({detail}); \
upgrade requires manual confirmation"
            )),
            Self::Unreadable(detail) => LegacyV1Detection::Unreadable(format!(
                "failed to inspect '{display}' read-only ({detail}); \
upgrade requires manual confirmation"
            )),
        }
    }
}

fn is_enospc_io(err: &io::Error) -> bool {
    #[cfg(unix)]
    if err.raw_os_error() == Some(UNIX_ENOSPC) {
        return true;
    }
    format!("{:?}", err.kind()) == "StorageFull"
}

fn resolve_probe_root(explicit: Option<&Path>) -> Result<PathBuf, ProbeError> {
    let candidate = explicit
        .map(Path::to_path_buf)
        .or_else(|| {
            env::var_os(LEGACY_PROBE_DIR_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(env::temp_dir);
    fs::canonicalize(&candidate).map_err(|err| {
        ProbeError::from_io(
            &err,
            Some(&candidate),
            &format!(
                "failed to access probe temporary directory '{}'",
                candidate.display()
            ),
        )
    })
}

struct SourceDbHeader {
    page_size: usize,
}

#[derive(Clone, Copy, Debug)]
enum WalCheck {
    AbsentOrEmpty,
    NonEmpty(Option<u64>),
}

#[derive(Clone, Copy)]
struct ProbeStatHooks<'a> {
    symlink_metadata: &'a dyn Fn(&Path) -> io::Result<fs::Metadata>,
    follow_metadata: &'a dyn Fn(&Path) -> io::Result<fs::Metadata>,
    file_state: &'a dyn Fn(&Path) -> io::Result<Option<ProbeFileState>>,
}

impl Default for ProbeStatHooks<'static> {
    fn default() -> Self {
        Self {
            symlink_metadata: &|p| fs::symlink_metadata(p),
            follow_metadata: &|p| fs::metadata(p),
            file_state: &probe_file_state,
        }
    }
}

/// Checks `-wal` first with minimal, fault-tolerant metadata/read inspection.
///
/// If metadata indicates a non-empty file, or if `stat` fails yet opening/reading confirms
/// the file exists and is non-empty, returns [`WalCheck::NonEmpty`] immediately so callers
/// return `RequiresManualConfirmation` without touching `-journal`, `-shm`, or the main DB.
fn check_wal_non_empty(wal_path: &Path, hooks: ProbeStatHooks<'_>) -> Result<WalCheck, ProbeError> {
    match (hooks.symlink_metadata)(wal_path) {
        Ok(meta) => {
            if meta.is_file() {
                if meta.len() > 0 {
                    return Ok(WalCheck::NonEmpty(Some(meta.len())));
                }
                return Ok(WalCheck::AbsentOrEmpty);
            }
            if meta.file_type().is_symlink()
                && let Ok(target) = (hooks.follow_metadata)(wal_path)
                && target.is_file()
                && target.len() > 0
            {
                return Ok(WalCheck::NonEmpty(Some(target.len())));
            }
            Ok(WalCheck::AbsentOrEmpty)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(WalCheck::AbsentOrEmpty),
        Err(err) => {
            if let Ok(meta) = (hooks.follow_metadata)(wal_path)
                && meta.is_file()
                && meta.len() > 0
            {
                return Ok(WalCheck::NonEmpty(Some(meta.len())));
            }
            if let Ok(mut file) = File::open(wal_path) {
                if let Ok(meta) = file.metadata()
                    && meta.is_file()
                    && meta.len() > 0
                {
                    return Ok(WalCheck::NonEmpty(Some(meta.len())));
                }
                let mut byte = [0_u8; 1];
                if let Ok(n) = file.read(&mut byte)
                    && n > 0
                {
                    return Ok(WalCheck::NonEmpty(None));
                }
            }
            Err(ProbeError::Unreadable(format!(
                "cannot stat WAL sidecar: {err}"
            )))
        }
    }
}

fn non_empty_wal_confirmation(path: &Path, wal_path: &Path, len: Option<u64>) -> LegacyV1Detection {
    let reason = match len {
        Some(bytes) => format!(
            "non-empty SQLite WAL sidecar '{}' ({bytes} bytes) exists alongside '{}'",
            wal_path.display(),
            path.display(),
        ),
        None => format!(
            "non-empty SQLite WAL sidecar '{}' exists alongside '{}'",
            wal_path.display(),
            path.display(),
        ),
    };
    LegacyV1Detection::RequiresManualConfirmation(reason)
}

fn probe_database(
    path: &Path,
    probe_dir: Option<&Path>,
    temp_write_limit_bytes: Option<usize>,
) -> Result<(PathBuf, LegacyV1Detection, usize), ProbeError> {
    probe_database_with_hooks(
        path,
        probe_dir,
        temp_write_limit_bytes,
        ProbeStatHooks::default(),
    )
}

fn probe_database_with_hooks(
    path: &Path,
    probe_dir: Option<&Path>,
    temp_write_limit_bytes: Option<usize>,
    hooks: ProbeStatHooks<'_>,
) -> Result<(PathBuf, LegacyV1Detection, usize), ProbeError> {
    let path = resolve_database_path(path)
        .map_err(|err| ProbeError::Unreadable(format!("cannot resolve path: {err}")))?;
    let wal_path = wal_sidecar_path(&path);

    // 1. Check -wal first using minimal, fault-tolerant inspection.
    //    Any non-empty -wal immediately returns RequiresManualConfirmation without
    //    checking -journal, -shm, or main database metadata/header.
    if let WalCheck::NonEmpty(len) = check_wal_non_empty(&wal_path, hooks)? {
        let detection = non_empty_wal_confirmation(&path, &wal_path, len);
        return Ok((path, detection, 0));
    }

    // 2. Only when -wal is absent or 0-length do we inspect -journal, -shm, and the main DB.
    let mut journal_path = path.as_os_str().to_os_string();
    journal_path.push("-journal");
    let journal_path = PathBuf::from(journal_path);
    let mut shm_path = path.as_os_str().to_os_string();
    shm_path.push("-shm");
    let shm_path = PathBuf::from(shm_path);
    let source = [&path, &wal_path, &journal_path, &shm_path];
    let before = [
        (hooks.file_state)(source[0])
            .map_err(|err| ProbeError::Unreadable(format!("cannot stat database: {err}")))?,
        (hooks.file_state)(source[1])
            .map_err(|err| ProbeError::Unreadable(format!("cannot stat WAL sidecar: {err}")))?,
        (hooks.file_state)(source[2])
            .map_err(|err| ProbeError::Unreadable(format!("cannot stat journal sidecar: {err}")))?,
        (hooks.file_state)(source[3])
            .map_err(|err| ProbeError::Unreadable(format!("cannot stat SHM sidecar: {err}")))?,
    ];

    // Re-check in case -wal became non-empty between step 1 and step 2.
    if let Some(wal) = before[1].as_ref()
        && wal.len > 0
    {
        let detection = non_empty_wal_confirmation(&path, &wal_path, Some(wal.len));
        return Ok((path, detection, 0));
    }

    let Some(db_state) = before[0].as_ref() else {
        if before[1].is_some() || before[2].is_some() || before[3].is_some() {
            return Err(ProbeError::Unreadable(
                "orphaned SQLite sidecar exists without the main database".to_owned(),
            ));
        }
        return Ok((path, LegacyV1Detection::NotV1, 0));
    };
    if before[2].as_ref().is_some_and(|journal| journal.len > 0) {
        return Err(ProbeError::Unreadable(
            "a non-empty rollback journal requires recovery before probing".to_owned(),
        ));
    }

    // Validate the main database header before copying its bounded prefix.
    let source_header = validate_source_db_header(&path, db_state.len)?;

    let temp_root = resolve_probe_root(probe_dir)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix("netqmon-legacy-probe-");
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    let temp = builder.tempdir_in(&temp_root).map_err(|err| {
        ProbeError::from_io(
            &err,
            Some(&temp_root),
            "failed to create temporary probe directory",
        )
    })?;
    let copy_path = temp.path().join("probe.db");
    let copied_db_len = write_bounded_probe_copy(
        &path,
        db_state.len,
        &copy_path,
        &temp_root,
        temp_write_limit_bytes,
    )?;

    let effective_db_len = db_state.len;
    let db_truncated = effective_db_len > copied_db_len as u64;
    if db_truncated && let Some(header) = source_header.as_ref() {
        patch_probe_copy_page_count(&copy_path, copied_db_len, header.page_size, &temp_root)?;
    }

    let peak_before_open = directory_total_bytes(temp.path()).map_err(|err| {
        ProbeError::from_io(&err, Some(&temp_root), "failed to measure probe dir")
    })?;

    let uri_path = sqlite_immutable_uri(&copy_path);
    let connection = open_immutable_probe_connection(&uri_path, effective_db_len, &temp_root)?;
    let detection = inspect_legacy_schema(&connection, db_truncated)
        .map_err(|err| classify_sqlite_probe_error(&err, effective_db_len, &temp_root))?;

    let peak_after_query = directory_total_bytes(temp.path()).map_err(|err| {
        ProbeError::from_io(&err, Some(&temp_root), "failed to measure probe dir")
    })?;
    connection
        .close()
        .map_err(|(_, err)| classify_sqlite_probe_error(&err, effective_db_len, &temp_root))?;
    temp.close().map_err(|err| {
        ProbeError::Unreadable(format!("failed to clean temporary probe directory: {err}"))
    })?;

    verify_source_unchanged(&source, &before, hooks.file_state)?;
    Ok((path, detection, peak_before_open.max(peak_after_query)))
}

fn open_immutable_probe_connection(
    uri_path: &Path,
    effective_db_len: u64,
    temp_root: &Path,
) -> Result<Connection, ProbeError> {
    Connection::open_with_flags(
        uri_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|err| classify_sqlite_probe_error(&err, effective_db_len, temp_root))
}

fn verify_source_unchanged(
    source: &[&PathBuf; 4],
    before: &[Option<ProbeFileState>; 4],
    file_state: &dyn Fn(&Path) -> io::Result<Option<ProbeFileState>>,
) -> Result<(), ProbeError> {
    // Reject a source that changed while the bounded prefix and WAL were being
    // inspected, for example during a checkpoint or WAL reset.
    for (file, expected) in source.iter().zip(before) {
        let after = file_state(file).map_err(|err| {
            ProbeError::Unreadable(format!("cannot re-stat database during probe: {err}"))
        })?;
        if after != *expected {
            return Err(ProbeError::Unreadable(
                "database files changed during the read-only probe".to_owned(),
            ));
        }
    }
    Ok(())
}

fn classify_sqlite_probe_error(err: &rusqlite::Error, db_len: u64, temp_root: &Path) -> ProbeError {
    if matches!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull)) {
        return ProbeError::NoSpace {
            temp_root: temp_root.to_path_buf(),
            detail: format!("SQLite reported disk full: {err}"),
        };
    }
    if db_len > LEGACY_PROBE_MAX_DB_PREFIX_BYTES as u64 {
        return ProbeError::SchemaPrefixExceeded {
            detail: format!(
                "database is {db_len} bytes and sqlite_schema spans beyond the \
{LEGACY_PROBE_MAX_DB_PREFIX_BYTES}-byte prefix (or is corrupt/encrypted): {err}"
            ),
        };
    }
    ProbeError::Unreadable(format!("SQLite read-only schema inspection failed: {err}"))
}

fn validate_source_db_header(
    db_path: &Path,
    db_len: u64,
) -> Result<Option<SourceDbHeader>, ProbeError> {
    if db_len == 0 {
        return Ok(None);
    }
    if db_len < SQLITE_HEADER_BYTES as u64 {
        return Err(ProbeError::Unreadable(format!(
            "truncated SQLite header ({db_len} bytes < {SQLITE_HEADER_BYTES} bytes)"
        )));
    }

    let mut header = [0_u8; SQLITE_HEADER_BYTES];
    File::open(db_path)
        .and_then(|mut f| f.read_exact(&mut header))
        .map_err(|err| ProbeError::Unreadable(format!("failed to read SQLite header: {err}")))?;

    if &header[0..16] != SQLITE_MAGIC {
        return Err(ProbeError::Unreadable(
            "invalid SQLite magic header (file may be encrypted or corrupt)".to_owned(),
        ));
    }
    let page_size = parse_sqlite_page_size(u16::from_be_bytes([header[16], header[17]]))
        .ok_or_else(|| ProbeError::Unreadable("invalid SQLite page size in header".to_owned()))?;
    let page_size_u64 = page_size as u64;
    if db_len % page_size_u64 != 0 {
        return Err(ProbeError::Unreadable(format!(
            "truncated SQLite database ({db_len} bytes is not a multiple of page size {page_size})"
        )));
    }
    let header_pages = u64::from(u32::from_be_bytes([
        header[28], header[29], header[30], header[31],
    ]));
    if header_pages > 0 && header_pages.saturating_mul(page_size_u64) > db_len {
        return Err(ProbeError::Unreadable(format!(
            "truncated SQLite database (header expects {} bytes, found {db_len} bytes)",
            header_pages.saturating_mul(page_size_u64)
        )));
    }

    Ok(Some(SourceDbHeader { page_size }))
}

fn parse_sqlite_page_size(raw: u16) -> Option<usize> {
    let size = if raw == 1 { 65_536 } else { usize::from(raw) };
    if (512..=65_536).contains(&size) && size.is_power_of_two() {
        Some(size)
    } else {
        None
    }
}

fn write_bounded_probe_copy(
    db_path: &Path,
    db_len: u64,
    copy_path: &Path,
    temp_root: &Path,
    temp_write_limit_bytes: Option<usize>,
) -> Result<usize, ProbeError> {
    let mut source = File::open(db_path)
        .map_err(|err| ProbeError::Unreadable(format!("failed to open source database: {err}")))?;
    let mut dest = OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(copy_path)
        .map_err(|err| ProbeError::from_io(&err, Some(temp_root), "failed to create probe copy"))?;

    let prefix_cap = LEGACY_PROBE_MAX_DB_PREFIX_BYTES;
    let target_prefix = usize::try_from(db_len.min(prefix_cap as u64)).unwrap_or(prefix_cap);
    let mut remaining = target_prefix;
    let mut written_max = 0_usize;
    let mut buf = vec![0_u8; PROBE_COPY_CHUNK_BYTES];

    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = source.read(&mut buf[..to_read]).map_err(|err| {
            ProbeError::Unreadable(format!("failed to read source database: {err}"))
        })?;
        if n == 0 {
            break;
        }
        check_simulated_temp_limit(written_max + n, temp_write_limit_bytes, temp_root)?;
        dest.write_all(&buf[..n]).map_err(|err| {
            ProbeError::from_io(&err, Some(temp_root), "failed to write probe prefix")
        })?;
        written_max += n;
        remaining -= n;
    }

    dest.flush()
        .map_err(|err| ProbeError::from_io(&err, Some(temp_root), "failed to flush probe copy"))?;
    Ok(written_max)
}

/// Adjusts the temporary probe copy's header `nPage` (bytes 28..32) to match the
/// bounded prefix length so SQLite's `lockBtree()` can inspect `sqlite_schema`
/// without falsely rejecting valid databases larger than the prefix cap.
/// If `sqlite_schema` actually references pages beyond the prefix, querying
/// `sqlite_schema` still fails with `SQLITE_CORRUPT` (fail-closed).
fn patch_probe_copy_page_count(
    copy_path: &Path,
    copied_db_len: usize,
    page_size: usize,
    temp_root: &Path,
) -> Result<(), ProbeError> {
    let mut file = OpenOptions::new()
        .write(true)
        .open(copy_path)
        .map_err(|err| ProbeError::from_io(&err, Some(temp_root), "failed to reopen probe copy"))?;
    let prefix_pages = u32::try_from(copied_db_len / page_size).unwrap_or(0);
    file.seek(SeekFrom::Start(28))
        .map_err(|err| ProbeError::from_io(&err, Some(temp_root), "failed to seek probe header"))?;
    file.write_all(&prefix_pages.to_be_bytes()).map_err(|err| {
        ProbeError::from_io(&err, Some(temp_root), "failed to update probe header")
    })?;
    file.flush().map_err(|err| {
        ProbeError::from_io(&err, Some(temp_root), "failed to flush probe header")
    })?;
    Ok(())
}

fn check_simulated_temp_limit(
    needed_bytes: usize,
    limit: Option<usize>,
    temp_root: &Path,
) -> Result<(), ProbeError> {
    if let Some(limit) = limit
        && needed_bytes > limit
    {
        #[cfg(unix)]
        let err = io::Error::from_raw_os_error(UNIX_ENOSPC);
        #[cfg(not(unix))]
        let err = io::Error::other("simulated ENOSPC: no space left on device");
        return Err(ProbeError::from_io(
            &err,
            Some(temp_root),
            "temporary probe write exceeded simulated capacity",
        ));
    }
    Ok(())
}

fn directory_total_bytes(dir: &Path) -> io::Result<usize> {
    let mut total = 0_usize;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            total = total.saturating_add(usize::try_from(meta.len()).unwrap_or(usize::MAX));
        }
    }
    Ok(total)
}

fn sqlite_immutable_uri(path: &Path) -> PathBuf {
    #[cfg(unix)]
    let raw_bytes = path.as_os_str().as_bytes();
    #[cfg(not(unix))]
    let raw_string = path.to_string_lossy();
    #[cfg(not(unix))]
    let raw_bytes = raw_string.as_bytes();

    let mut uri = String::with_capacity(raw_bytes.len() + 32);
    uri.push_str("file://");
    #[cfg(not(unix))]
    if !raw_bytes.starts_with(b"/") {
        uri.push('/');
    }
    for &byte in raw_bytes {
        #[cfg(not(unix))]
        let byte = if byte == b'\\' { b'/' } else { byte };
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            uri.push(char::from(byte));
        } else {
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?immutable=1");
    PathBuf::from(uri)
}

fn resolve_database_path(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // Resolve the parent for a new file as well. SQLite gets an
            // absolute native path, even if the filename starts with "file:".
            let name = path.file_name().ok_or(err)?;
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Ok(fs::canonicalize(parent)?.join(name))
        }
        Err(err) => Err(err),
    }
}

#[derive(PartialEq, Eq)]
struct ProbeFileState {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    identity_and_change_time: (u64, u64, i64, i64),
}

fn probe_file_state(path: &Path) -> io::Result<Option<ProbeFileState>> {
    // Sidecars must be regular files. This also rejects dangling symlinks,
    // which would otherwise look like missing files to metadata().
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    Ok(Some(ProbeFileState {
        len: metadata.len(),
        modified: metadata.modified()?,
        #[cfg(unix)]
        identity_and_change_time: (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ),
    }))
}

fn inspect_legacy_schema(
    connection: &Connection,
    db_truncated: bool,
) -> rusqlite::Result<LegacyV1Detection> {
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_schema
         WHERE type = 'table'
           AND (name = 'flow_sessions'
                OR name GLOB 'traffic_*'
                OR name GLOB 'flow_rollup_*')
         ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    if !tables.is_empty() {
        let mut total_rows = 0_u64;
        for table in &tables {
            let escaped = table.replace('"', "\"\"");
            if db_truncated {
                let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{escaped}\")");
                if let Ok(exists) = connection.query_row(&sql, [], |row| row.get::<_, bool>(0))
                    && exists
                {
                    total_rows = total_rows.saturating_add(1);
                }
            } else {
                let sql = format!("SELECT COUNT(*) FROM \"{escaped}\"");
                let count: i64 = connection.query_row(&sql, [], |row| row.get(0))?;
                total_rows = total_rows.saturating_add(u64::try_from(count).unwrap_or(0));
            }
        }
        return Ok(LegacyV1Detection::V1WithTraffic {
            tables,
            rows: total_rows,
        });
    }

    let has_control_plane_migrations: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_schema
            WHERE type = 'table' AND name = 'control_plane_schema_migrations'
        )",
        [],
        |row| row.get(0),
    )?;
    let has_legacy_migrations: bool = connection.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_schema
            WHERE type = 'table' AND name = 'schema_migrations'
        )",
        [],
        |row| row.get(0),
    )?;
    if !has_control_plane_migrations && has_legacy_migrations {
        let has_migration_rows: bool = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations)",
            [],
            |row| row.get(0),
        )?;
        if has_migration_rows {
            return Ok(LegacyV1Detection::V1WithTraffic {
                tables: vec!["schema_migrations".to_owned()],
                rows: 0,
            });
        }
    }

    Ok(LegacyV1Detection::NotV1)
}

fn format_group_backup_step(display: &std::path::Display<'_>, backup_path: &str) -> String {
    format!(
        "first stop all SQLite clients and writers accessing '{display}' (including netqmon itself), \
then at the same point in time copy or archive the entire database group ('{display}' plus any \
'-wal', '-shm', and '-journal' sidecars) together as a single group to '{backup_path}', and \
verify sha256 checksums for each backed-up file"
    )
}

/// Formats an operator-facing fail-closed error message with backup, reset, rollback, and impact details.
#[must_use]
pub fn format_legacy_v1_error(db_path: &Path, detection: &LegacyV1Detection) -> String {
    let display = db_path.display();
    let backup_path = format!("{display}.v1.bak");
    let group_backup = format_group_backup_step(&display, &backup_path);
    match detection {
        LegacyV1Detection::V1WithTraffic { tables, rows } => {
            let preview = if tables.len() <= 5 {
                tables.join(", ")
            } else {
                format!(
                    "{}, ... (+{} more)",
                    tables[..5].join(", "),
                    tables.len() - 5
                )
            };
            format!(
                "refusing to start storage-v2 on legacy V1 SQLite database '{display}': \
detected {table_count} V1 schema/traffic table(s) ({preview}) containing {rows} row(s). \
Automatic V1 traffic migration is disabled, and '{display}' was NOT modified or deleted. \
Backup: {group_backup}. \
Reset for V2: after verifying the sha256 backup, preserve the original database group and any existing V2 directory. \
Set NETQMON_COLLECTOR_DATABASE_PATH to a clean path and use a separate new V2 traffic directory. \
Rollback to V1: deploy the previous V1 release with its original configuration and database group or a verified backup. \
Impact: V1 historical traffic (flow_sessions/traffic_*) is not migrated to V2, and resetting the database \
requires re-enrolling gateways, recreating the admin account/sessions, and re-applying device aliases/settings \
(all original non-traffic metadata remains preserved in '{backup_path}').",
                table_count = tables.len(),
            )
        }
        LegacyV1Detection::RequiresManualConfirmation(reason) => format!(
            "refusing to start storage-v2 on '{display}': {reason}. \
upgrade requires manual confirmation, and '{display}' and its '-wal'/'-shm'/'-journal' sidecars were NOT \
modified, checkpointed, or deleted. \
Next steps (choose one safe path): \
(1) Stop all SQLite clients and writers accessing '{display}' (including netqmon itself), \
then have SQLite run the checkpoint: `sqlite3 '{display}' \"PRAGMA wal_checkpoint(TRUNCATE);\"` \
(checkpoint must be performed by SQLite, never by manually moving sidecar files); OR \
(2) To back up before resetting: {group_backup}; only after verifying sha256 checksums for every file, \
preserve the original database group and any existing V2 directory. Set NETQMON_COLLECTOR_DATABASE_PATH to a clean path \
and use a separate new V2 traffic directory. To roll back, deploy the previous V1 release with its original configuration \
and database group or a verified backup. \
WARNING: Never delete '-wal' directly—deleting the WAL discards committed data and is prohibited."
        ),
        LegacyV1Detection::Unreadable(reason) if reason.contains("ENOSPC") => format!(
            "refusing to start storage-v2 because the bounded read-only legacy probe of '{display}' \
ran out of temporary space ({reason}). '{display}' was NOT cleared, migrated, or deleted. \
Upgrade requires manual confirmation: free space in your temporary directory, set \
{LEGACY_PROBE_DIR_ENV} or TMPDIR, or pass '--legacy-probe-dir <DIR>' pointing to a filesystem \
with at least 1 MiB ({LEGACY_PROBE_MAX_TEMP_BYTES} bytes) free; if backing up before initializing V2, \
{group_backup}, and only after verification initialize a clean V2 control-plane database."
        ),
        LegacyV1Detection::Unreadable(reason) => format!(
            "refusing to start storage-v2 because existing database '{display}' could not be \
verified read-only ({reason}). '{display}' was NOT cleared, migrated, or deleted. \
Upgrade requires manual confirmation: {group_backup}; verify file permissions or SQLite \
integrity (or inspect the schema manually if it exceeds the {LEGACY_PROBE_MAX_DB_PREFIX_BYTES}-byte \
bounded probe), and only after verification initialize V2 at a separate clean path. Preserve the backed-up group and any existing V2 directory. \
To roll back a V1 deployment, deploy the previous V1 release with its original configuration and verified database group."
        ),
        LegacyV1Detection::NotV1 => format!(
            "database '{display}' is compatible with storage-v2 control-plane initialization"
        ),
    }
}

pub(crate) fn control_plane_migrate(connection: &Connection) -> rusqlite::Result<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS control_plane_schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );",
    )?;
    for (version, sql) in CONTROL_PLANE_MIGRATIONS {
        let applied = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM control_plane_schema_migrations WHERE version = ?1)",
            [version],
            |row| row.get::<_, bool>(0),
        )?;
        if applied {
            continue;
        }
        let transaction = connection.unchecked_transaction()?;
        transaction.execute_batch(sql)?;
        transaction.execute(
            "INSERT INTO control_plane_schema_migrations(version, applied_at)
             VALUES (?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))",
            [version],
        )?;
        transaction.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    use super::*;
    use crate::{SqliteStorage, StorageError};

    fn sha256_file(path: &Path) -> [u8; 32] {
        let bytes = fs::read(path).unwrap();
        Sha256::digest(&bytes).into()
    }

    fn create_legacy_v1_db(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at INTEGER NOT NULL
                );
                INSERT INTO schema_migrations(version, applied_at) VALUES (1, 1700000000000);
                CREATE TABLE gateways (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL
                );
                INSERT INTO gateways(id, name) VALUES ('gw-v1', 'legacy-router');
                CREATE TABLE flow_sessions (
                    id TEXT PRIMARY KEY,
                    gateway_id TEXT NOT NULL
                );
                INSERT INTO flow_sessions(id, gateway_id) VALUES ('sess-1', 'gw-v1');
                CREATE TABLE traffic_total_minute (
                    timestamp INTEGER NOT NULL,
                    gateway_id TEXT NOT NULL,
                    upload_bytes INTEGER NOT NULL,
                    download_bytes INTEGER NOT NULL,
                    packets INTEGER NOT NULL,
                    flow_count INTEGER NOT NULL,
                    PRIMARY KEY (timestamp, gateway_id)
                );
                INSERT INTO traffic_total_minute(timestamp, gateway_id, upload_bytes, download_bytes, packets, flow_count)
                VALUES (1700000000000, 'gw-v1', 512, 256, 4, 1);",
            )
            .unwrap();
    }

    #[test]
    fn detect_legacy_v1_does_not_modify_database() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy-v1.db");
        create_legacy_v1_db(&db_path);

        let before_meta = fs::metadata(&db_path).unwrap();
        let before_mtime = before_meta.modified().unwrap();
        let before_len = before_meta.len();
        let before_hash = sha256_file(&db_path);
        let wal_path = wal_sidecar_path(&db_path);
        assert!(!wal_path.exists());

        let detection = detect_legacy_v1(&db_path);
        match &detection {
            LegacyV1Detection::V1WithTraffic { tables, rows } => {
                assert!(tables.iter().any(|t| t == "flow_sessions"), "{tables:?}");
                assert!(
                    tables.iter().any(|t| t == "traffic_total_minute"),
                    "{tables:?}"
                );
                assert!(*rows > 0, "expected traffic rows > 0, got {rows}");
            }
            other => panic!("expected V1WithTraffic, got {other:?}"),
        }

        // Repeat probe to be certain read-only inspection leaves no side effects.
        assert_eq!(detect_legacy_v1(&db_path), detection);

        let after_meta = fs::metadata(&db_path).unwrap();
        assert_eq!(after_meta.modified().unwrap(), before_mtime);
        assert_eq!(after_meta.len(), before_len);
        assert_eq!(sha256_file(&db_path), before_hash);
        assert!(!wal_path.exists());
    }

    #[test]
    fn detect_legacy_v1_reports_unreadable_and_not_v1_accurately() {
        let dir = tempdir().unwrap();
        assert_eq!(
            detect_legacy_v1(dir.path().join("missing.db")),
            LegacyV1Detection::NotV1
        );
        assert!(matches!(
            detect_legacy_v1(dir.path()),
            LegacyV1Detection::Unreadable(_)
        ));
        let corrupt = dir.path().join("corrupt.db");
        fs::write(&corrupt, b"not a valid sqlite3 database file").unwrap();
        assert!(matches!(
            detect_legacy_v1(&corrupt),
            LegacyV1Detection::Unreadable(_)
        ));
    }

    #[test]
    fn new_database_creates_only_control_plane_tables() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control-plane.db");
        let storage = SqliteStorage::open_control_plane(&db_path).unwrap();

        let mut stmt = storage
            .connection()
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();

        for required in [
            "sites",
            "gateways",
            "users",
            "auth_sessions",
            "devices",
            "device_addresses",
            "device_evidence",
            "settings",
            "dns_observations",
            "ingest_batches",
            "self_host_endpoint_evidence",
            "control_plane_schema_migrations",
        ] {
            assert!(
                tables.iter().any(|name| name == required),
                "missing control-plane table {required}: {tables:?}"
            );
        }
        assert!(
            !tables.iter().any(|name| {
                name == "flow_sessions"
                    || name == "schema_migrations"
                    || name.starts_with("traffic_")
                    || name.starts_with("flow_")
            }),
            "unexpected legacy V1 table created in control-plane DB: {tables:?}"
        );
        drop(stmt);
        drop(storage);
        assert_eq!(detect_legacy_v1(&db_path), LegacyV1Detection::NotV1);
        // Re-opening the control-plane database is idempotent.
        assert!(SqliteStorage::open_control_plane(&db_path).is_ok());
    }

    #[test]
    fn open_control_plane_fails_closed_and_preserves_legacy_file() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("netqmon.db");
        create_legacy_v1_db(&db_path);
        let before_hash = sha256_file(&db_path);
        let before_mtime = fs::metadata(&db_path).unwrap().modified().unwrap();

        let Err(err) = SqliteStorage::open_control_plane(&db_path) else {
            panic!("control-plane open must fail closed on legacy V1 database");
        };
        assert!(
            matches!(err, StorageError::LegacyV1(_)),
            "expected LegacyV1 error, got {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains(".v1.bak"), "missing backup path in: {msg}");
        assert!(msg.contains("Reset"), "missing reset steps in: {msg}");
        assert!(msg.contains("Impact"), "missing impact notice in: {msg}");

        assert!(db_path.exists());
        assert_eq!(sha256_file(&db_path), before_hash);
        assert_eq!(
            fs::metadata(&db_path).unwrap().modified().unwrap(),
            before_mtime
        );
    }

    #[test]
    fn bounded_probe_uses_under_1mib_temp_space() {
        let source_dir = tempdir().unwrap();
        let probe_root = tempdir().unwrap();

        // Large V1 DB (> 2 MiB) where traffic payload exceeds the bounded prefix.
        let v1_db = source_dir.path().join("large-v1.db");
        create_legacy_v1_db(&v1_db);
        {
            let conn = rusqlite::Connection::open(&v1_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS bulk_padding(id INTEGER PRIMARY KEY, payload BLOB);
                 WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 600)
                 INSERT INTO bulk_padding(payload) SELECT zeroblob(4096) FROM cnt;",
            )
            .unwrap();
        }
        let v1_len = fs::metadata(&v1_db).unwrap().len();
        assert!(
            v1_len > 2 * 1024 * 1024,
            "expected > 2 MiB V1 DB, got {v1_len}"
        );

        let (_, v1_detection, v1_peak) =
            probe_database(&v1_db, Some(probe_root.path()), None).unwrap();
        assert!(
            matches!(v1_detection, LegacyV1Detection::V1WithTraffic { ref tables, .. } if tables.iter().any(|t| t == "flow_sessions")),
            "expected V1WithTraffic on > 2 MiB V1 DB, got {v1_detection:?}"
        );
        assert!(v1_peak > 0 && v1_peak <= LEGACY_PROBE_MAX_DB_PREFIX_BYTES);
        assert!(
            v1_peak < 1_048_576,
            "peak temp space must stay strictly under 1 MiB, got {v1_peak}"
        );
        assert!(
            fs::read_dir(probe_root.path()).unwrap().next().is_none(),
            "probe temp dir must be cleaned after probe"
        );

        // Large V2 control-plane DB (> 2 MiB) should also probe under 1 MiB and succeed as NotV1.
        let v2_db = source_dir.path().join("large-v2.db");
        {
            let storage =
                SqliteStorage::open_control_plane_with_probe_dir(&v2_db, Some(probe_root.path()))
                    .unwrap();
            storage
                .connection()
                .execute_batch(
                    "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 700)
                     INSERT INTO settings(key, value, updated_at)
                     SELECT printf('pad-%04d', x), hex(zeroblob(2000)), 1700000000000 + x FROM cnt;
                     PRAGMA wal_checkpoint(TRUNCATE);",
                )
                .unwrap();
        }
        let v2_len = fs::metadata(&v2_db).unwrap().len();
        assert!(
            v2_len > 2 * 1024 * 1024,
            "expected > 2 MiB V2 DB, got {v2_len}"
        );

        let (_, v2_detection, v2_peak) =
            probe_database(&v2_db, Some(probe_root.path()), None).unwrap();
        assert_eq!(v2_detection, LegacyV1Detection::NotV1);
        assert!(v2_peak > 0 && v2_peak <= LEGACY_PROBE_MAX_DB_PREFIX_BYTES);
        assert!(v2_peak < 1_048_576);
        assert!(
            SqliteStorage::open_control_plane_with_probe_dir(&v2_db, Some(probe_root.path()))
                .is_ok()
        );
    }

    #[test]
    fn truncated_or_unparseable_prefix_fails_closed() {
        let dir = tempdir().unwrap();
        let probe_root = tempdir().unwrap();

        // 1. Truncated SQLite header (< 100 bytes).
        let short_hdr = dir.path().join("short-header.db");
        fs::write(&short_hdr, b"SQLite format 3\0short").unwrap();
        let detection = detect_legacy_v1_with_probe_dir(&short_hdr, Some(probe_root.path()));
        assert!(
            matches!(detection, LegacyV1Detection::Unreadable(_)),
            "{detection:?}"
        );
        let err =
            SqliteStorage::open_control_plane_with_probe_dir(&short_hdr, Some(probe_root.path()))
                .unwrap_err();
        assert!(
            err.to_string()
                .to_ascii_lowercase()
                .contains("manual confirmation"),
            "missing manual confirmation guidance: {err}"
        );

        // 2. Valid DB truncated mid-file on disk.
        let truncated_db = dir.path().join("truncated-mid.db");
        drop(SqliteStorage::open_control_plane(&truncated_db).unwrap());
        let full_len = fs::metadata(&truncated_db).unwrap().len();
        assert!(full_len >= 8192);
        OpenOptions::new()
            .write(true)
            .open(&truncated_db)
            .unwrap()
            .set_len(4096)
            .unwrap();
        assert!(matches!(
            detect_legacy_v1_with_probe_dir(&truncated_db, Some(probe_root.path())),
            LegacyV1Detection::Unreadable(_)
        ));
        assert!(matches!(
            SqliteStorage::open_control_plane_with_probe_dir(
                &truncated_db,
                Some(probe_root.path())
            ),
            Err(StorageError::LegacyV1(_))
        ));

        // 3. Encrypted / non-SQLite garbage >= 100 bytes.
        let encrypted_db = dir.path().join("encrypted.db");
        fs::write(&encrypted_db, vec![0xA5; 16 * 1024]).unwrap();
        assert!(matches!(
            detect_legacy_v1_with_probe_dir(&encrypted_db, Some(probe_root.path())),
            LegacyV1Detection::Unreadable(_)
        ));
        assert!(matches!(
            SqliteStorage::open_control_plane_with_probe_dir(
                &encrypted_db,
                Some(probe_root.path())
            ),
            Err(StorageError::LegacyV1(_))
        ));

        // 4. Huge schema (> 1 MiB sqlite_schema) spanning beyond the bounded prefix must fail closed.
        let huge_schema_db = dir.path().join("huge-schema.db");
        {
            let conn = rusqlite::Connection::open(&huge_schema_db).unwrap();
            conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
            let padding = "col_padding_text_0123456789abcdef";
            let tx = conn.unchecked_transaction().unwrap();
            for i in 0..1_600 {
                let sql = format!(
                    "CREATE TABLE schema_pad_{i:04} (\
                     id INTEGER PRIMARY KEY, \
                     {padding}_a_{i} TEXT, {padding}_b_{i} TEXT, {padding}_c_{i} TEXT, \
                     {padding}_d_{i} TEXT, {padding}_e_{i} TEXT, {padding}_f_{i} TEXT, \
                     {padding}_g_{i} TEXT, {padding}_h_{i} TEXT, {padding}_i_{i} TEXT, \
                     {padding}_j_{i} TEXT, {padding}_k_{i} TEXT, {padding}_l_{i} TEXT)"
                );
                tx.execute_batch(&sql).unwrap();
            }
            // Place a V1 table at the end so its schema entry lands past 960 KiB.
            tx.execute_batch("CREATE TABLE flow_sessions(id INTEGER);")
                .unwrap();
            tx.commit().unwrap();
        }
        let huge_len = fs::metadata(&huge_schema_db).unwrap().len();
        assert!(
            huge_len > 1_048_576,
            "expected > 1 MiB schema DB, got {huge_len}"
        );
        let huge_detection =
            detect_legacy_v1_with_probe_dir(&huge_schema_db, Some(probe_root.path()));
        assert!(
            matches!(huge_detection, LegacyV1Detection::Unreadable(ref msg) if !msg.contains("ENOSPC")),
            "oversized schema must fail closed as Unreadable (not NotV1, not ENOSPC), got {huge_detection:?}"
        );
        let huge_err = SqliteStorage::open_control_plane_with_probe_dir(
            &huge_schema_db,
            Some(probe_root.path()),
        )
        .unwrap_err();
        let huge_err_msg = huge_err.to_string();
        assert!(
            huge_err_msg
                .to_ascii_lowercase()
                .contains("manual confirmation"),
            "{huge_err_msg}"
        );
        assert!(!huge_err_msg.contains("ENOSPC"), "{huge_err_msg}");
    }

    #[test]
    fn probe_with_wal_creates_no_side_files_in_source_dir() {
        let writer_dir = tempdir().unwrap();
        let writer = rusqlite::Connection::open(writer_dir.path().join("traffic.db")).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_checkpoint(TRUNCATE);
                 CREATE TABLE flow_sessions(id INTEGER);
                 INSERT INTO flow_sessions VALUES (1);",
            )
            .unwrap();

        // Copy only main DB + non-empty WAL (omit -shm) into source_dir.
        let source_dir = tempdir().unwrap();
        let db = source_dir.path().join("traffic.db");
        let wal = wal_sidecar_path(&db);
        fs::copy(writer_dir.path().join("traffic.db"), &db).unwrap();
        assert_eq!(detect_legacy_v1(&db), LegacyV1Detection::NotV1);
        assert!(fs::copy(writer_dir.path().join("traffic.db-wal"), &wal).unwrap() > 0);

        let mut before_entries = fs::read_dir(source_dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        before_entries.sort();
        assert_eq!(
            before_entries,
            vec![
                std::ffi::OsString::from("traffic.db"),
                std::ffi::OsString::from("traffic.db-wal")
            ]
        );
        let db_hash = sha256_file(&db);
        let wal_hash = sha256_file(&wal);

        // Also allow probe_dir to be a directory with special URI characters and spaces.
        let probe_parent = tempdir().unwrap();
        let special_probe_dir = probe_parent.path().join("probe dir %#?中文");
        fs::create_dir(&special_probe_dir).unwrap();

        let detection = detect_legacy_v1_with_probe_dir(&db, Some(&special_probe_dir));
        assert!(
            matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
            "expected RequiresManualConfirmation on non-empty WAL, got {detection:?}"
        );

        let err = SqliteStorage::open_control_plane_with_probe_dir(&db, Some(&special_probe_dir))
            .unwrap_err();
        assert!(matches!(err, StorageError::LegacyV1(_)), "{err:?}");

        let mut after_entries = fs::read_dir(source_dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        after_entries.sort();
        assert_eq!(after_entries, before_entries);
        assert_eq!(sha256_file(&db), db_hash);
        assert_eq!(sha256_file(&wal), wal_hash);
        assert!(fs::read_dir(&special_probe_dir).unwrap().next().is_none());

        // Confirm special probe_dir URI encoding also works when falling back to main DB probe.
        let clean_v1 = source_dir.path().join("clean-v1.db");
        create_legacy_v1_db(&clean_v1);
        assert!(matches!(
            detect_legacy_v1_with_probe_dir(&clean_v1, Some(&special_probe_dir)),
            LegacyV1Detection::V1WithTraffic { .. }
        ));
        assert!(fs::read_dir(&special_probe_dir).unwrap().next().is_none());
    }

    #[test]
    fn enospc_reports_actionable_error() {
        let dir = tempdir().unwrap();
        let constrained_probe_dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy-v1.db");
        create_legacy_v1_db(&db_path);
        let before_hash = sha256_file(&db_path);

        let err = probe_database(&db_path, Some(constrained_probe_dir.path()), Some(512))
            .expect_err("simulated ENOSPC probe directory must fail closed");
        let detection = err.into_unreadable(&db_path);
        assert!(
            matches!(detection, LegacyV1Detection::Unreadable(ref reason) if reason.contains("ENOSPC")),
            "{detection:?}"
        );
        let formatted = format_legacy_v1_error(&db_path, &detection);
        assert!(formatted.contains("ENOSPC"), "{formatted}");
        assert!(
            formatted.contains("--legacy-probe-dir"),
            "missing CLI remediation flag in: {formatted}"
        );
        assert!(
            formatted.contains(LEGACY_PROBE_DIR_ENV),
            "missing env remediation in: {formatted}"
        );
        assert!(
            formatted
                .to_ascii_lowercase()
                .contains("manual confirmation"),
            "missing manual confirmation notice in: {formatted}"
        );
        assert!(
            !formatted.contains("SQLite integrity"),
            "ENOSPC error must not mislead operator as SQLite corruption: {formatted}"
        );
        assert!(formatted.contains(".v1.bak"), "{formatted}");
        assert_eq!(sha256_file(&db_path), before_hash);
        assert!(
            fs::read_dir(constrained_probe_dir.path())
                .unwrap()
                .next()
                .is_none(),
            "failed probe must clean up its temp subdir"
        );
    }

    fn assert_no_control_plane_tables_written(db_path: &Path) {
        if fs::metadata(db_path).unwrap().len() == 0 {
            return;
        }
        let uri = sqlite_immutable_uri(db_path);
        let ro = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let has_cp: bool = ro
            .query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_schema
                    WHERE type = 'table' AND name = 'control_plane_schema_migrations'
                )",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !has_cp,
            "control_plane_schema_migrations must not be created on rejected DB"
        );
    }

    #[test]
    fn non_empty_wal_requires_manual_confirmation() {
        let probe_root = tempdir().unwrap();

        // 1. Valid SQLite WAL with committed frames (even alongside a clean DB) must fail closed
        //    with RequiresManualConfirmation without parsing WAL frames.
        {
            let writer_dir = tempdir().unwrap();
            let writer_db = writer_dir.path().join("valid-wal.db");
            let writer = Connection::open(&writer_db).unwrap();
            writer
                .execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA wal_checkpoint(TRUNCATE);
                     CREATE TABLE flow_sessions(id INTEGER);
                     INSERT INTO flow_sessions VALUES (1);",
                )
                .unwrap();

            let dir = tempdir().unwrap();
            let db = dir.path().join("valid-wal.db");
            let wal = wal_sidecar_path(&db);
            fs::copy(&writer_db, &db).unwrap();
            assert!(fs::copy(wal_sidecar_path(&writer_db), &wal).unwrap() > 0);
            let db_hash = sha256_file(&db);
            let wal_hash = sha256_file(&wal);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "valid non-empty WAL must require manual confirmation, got {detection:?}"
            );

            let err =
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    StorageError::LegacyV1(LegacyV1Error {
                        detection: LegacyV1Detection::RequiresManualConfirmation(_),
                        ..
                    })
                ),
                "expected LegacyV1(RequiresManualConfirmation), got {err:?}"
            );
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            assert!(lower.contains("manual confirmation"), "{msg}");
            assert!(lower.contains("stop") && lower.contains("netqmon"), "{msg}");
            assert!(lower.contains("wal_checkpoint"), "{msg}");
            assert!(msg.contains(".v1.bak"), "{msg}");
            assert_eq!(sha256_file(&db), db_hash);
            assert_eq!(sha256_file(&wal), wal_hash);
            assert!(!dir.path().join("valid-wal.db-shm").exists());
            assert_no_control_plane_tables_written(&db);
        }

        // 2. Arbitrary / invalid / truncated non-empty WAL bytes must equally require manual confirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("garbage-wal.db");
            create_legacy_v1_db(&db);
            let wal = wal_sidecar_path(&db);
            fs::write(&wal, b"not-a-valid-wal").unwrap();
            let db_hash = sha256_file(&db);
            let wal_hash = sha256_file(&wal);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "invalid non-empty WAL must require manual confirmation, got {detection:?}"
            );
            assert!(
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .is_err()
            );
            assert_eq!(sha256_file(&db), db_hash);
            assert_eq!(sha256_file(&wal), wal_hash);
            assert_no_control_plane_tables_written(&db);
        }

        // 3. Even a 0-byte main DB with a 1-byte WAL must fail closed with RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("empty-main-nonempty-wal.db");
            let wal = wal_sidecar_path(&db);
            fs::write(&db, b"").unwrap();
            fs::write(&wal, [0x00_u8]).unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::RequiresManualConfirmation(_)
            ));
            assert!(
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .is_err()
            );
            assert_eq!(fs::metadata(&db).unwrap().len(), 0);
        }
    }

    #[test]
    fn zero_length_wal_falls_back_to_header_probe() {
        let probe_root = tempdir().unwrap();

        // 1. Clean V2 control-plane DB + 0-byte WAL -> NotV1 and open_control_plane succeeds.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("cp-zero-wal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            fs::write(&wal, b"").unwrap();
            assert_eq!(fs::metadata(&wal).unwrap().len(), 0);

            assert_eq!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::NotV1
            );
            assert!(
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .is_ok()
            );
        }

        // 2. Legacy V1 DB + 0-byte WAL -> falls back to main DB probe and detects V1WithTraffic.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("v1-zero-wal.db");
            create_legacy_v1_db(&db);
            let wal = wal_sidecar_path(&db);
            fs::write(&wal, b"").unwrap();
            let db_hash = sha256_file(&db);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(
                    detection,
                    LegacyV1Detection::V1WithTraffic { ref tables, rows }
                    if tables.iter().any(|t| t == "flow_sessions") && rows > 0
                ),
                "expected V1WithTraffic via fallback header probe, got {detection:?}"
            );
            assert!(matches!(
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path())),
                Err(StorageError::LegacyV1(_))
            ));
            assert_eq!(sha256_file(&db), db_hash);
            assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
        }
    }

    #[test]
    fn missing_wal_header_probe_detects_v1_traffic_tables() {
        let dir = tempdir().unwrap();
        let probe_root = tempdir().unwrap();
        let db = dir.path().join("v1-no-wal.db");
        create_legacy_v1_db(&db);
        let wal = wal_sidecar_path(&db);
        assert!(!wal.exists());

        let before_hash = sha256_file(&db);
        let before_mtime = fs::metadata(&db).unwrap().modified().unwrap();

        let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
        match &detection {
            LegacyV1Detection::V1WithTraffic { tables, rows } => {
                assert!(tables.iter().any(|t| t == "flow_sessions"), "{tables:?}");
                assert!(
                    tables.iter().any(|t| t == "traffic_total_minute"),
                    "{tables:?}"
                );
                assert!(*rows > 0, "expected traffic rows > 0, got {rows}");
            }
            other => panic!("expected V1WithTraffic, got {other:?}"),
        }

        let err = SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
            .unwrap_err();
        assert!(matches!(err, StorageError::LegacyV1(_)), "{err:?}");
        assert!(!wal.exists());
        assert_eq!(sha256_file(&db), before_hash);
        assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), before_mtime);
        assert_no_control_plane_tables_written(&db);
    }

    #[test]
    fn corrupted_main_header_is_unreadable() {
        let probe_root = tempdir().unwrap();

        let assert_corrupt = |db: &Path, expected_keyword: &str| {
            let before_hash = sha256_file(db);
            let detection = detect_legacy_v1_with_probe_dir(db, Some(probe_root.path()));
            match &detection {
                LegacyV1Detection::Unreadable(msg) => {
                    assert!(
                        msg.to_ascii_lowercase().contains(expected_keyword),
                        "expected '{expected_keyword}' in '{msg}'"
                    );
                }
                other => panic!("expected Unreadable, got {other:?}"),
            }
            let err = SqliteStorage::open_control_plane_with_probe_dir(db, Some(probe_root.path()))
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    StorageError::LegacyV1(LegacyV1Error {
                        detection: LegacyV1Detection::Unreadable(_),
                        ..
                    })
                ),
                "expected LegacyV1(Unreadable), got {err:?}"
            );
            assert_eq!(sha256_file(db), before_hash);
        };

        // 1. Invalid SQLite magic header.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("bad-magic.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let mut bytes = fs::read(&db).unwrap();
            bytes[0..4].copy_from_slice(b"NOPE");
            fs::write(&db, &bytes).unwrap();
            assert_corrupt(&db, "magic");
        }

        // 2. Invalid SQLite page size (non-power-of-two).
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("bad-pagesize.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let mut bytes = fs::read(&db).unwrap();
            bytes[16..18].copy_from_slice(&3000_u16.to_be_bytes());
            fs::write(&db, &bytes).unwrap();
            assert_corrupt(&db, "page size");
        }

        // 3. Database file length not a multiple of page size.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("bad-modulo.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let mut bytes = fs::read(&db).unwrap();
            bytes.extend_from_slice(&[0_u8; 7]);
            fs::write(&db, &bytes).unwrap();
            assert_corrupt(&db, "page size");
        }

        // 4. Header nPage contradicts actual file length (expects more pages than on disk).
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("bad-npage.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let mut bytes = fs::read(&db).unwrap();
            bytes[28..32].copy_from_slice(&9999_u32.to_be_bytes());
            fs::write(&db, &bytes).unwrap();
            assert_corrupt(&db, "truncated");
        }

        // 5. Truncated header (< 100 bytes) with a 0-byte WAL sidecar.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("short-with-zero-wal.db");
            fs::write(&db, b"SQLite format 3\0short").unwrap();
            fs::write(wal_sidecar_path(&db), b"").unwrap();
            assert_corrupt(&db, "truncated");
        }
    }

    #[test]
    fn non_empty_wal_with_journal_requires_manual_confirmation() {
        let probe_root = tempdir().unwrap();

        let sidecar_path = |db: &Path, suffix: &str| {
            let mut s = db.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };

        // 1. Valid DB + non-empty -wal + non-empty -journal -> RequiresManualConfirmation (not Unreadable).
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-and-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            let journal = sidecar_path(&db, "-journal");
            fs::write(&wal, b"non-empty-wal-payload").unwrap();
            fs::write(&journal, b"non-empty-rollback-journal").unwrap();
            let db_hash = sha256_file(&db);
            let wal_hash = sha256_file(&wal);
            let journal_hash = sha256_file(&journal);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "non-empty -wal with non-empty -journal must return RequiresManualConfirmation, got {detection:?}"
            );
            let err =
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    StorageError::LegacyV1(LegacyV1Error {
                        detection: LegacyV1Detection::RequiresManualConfirmation(_),
                        ..
                    })
                ),
                "expected LegacyV1(RequiresManualConfirmation), got {err:?}"
            );
            assert_eq!(sha256_file(&db), db_hash);
            assert_eq!(sha256_file(&wal), wal_hash);
            assert_eq!(sha256_file(&journal), journal_hash);
        }

        // 2. Valid DB + non-empty -wal + non-empty -journal + non-empty -shm -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-journal-shm.db");
            create_legacy_v1_db(&db);
            fs::write(wal_sidecar_path(&db), b"wal-bytes").unwrap();
            fs::write(sidecar_path(&db, "-journal"), b"journal-bytes").unwrap();
            fs::write(sidecar_path(&db, "-shm"), b"shm-bytes").unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::RequiresManualConfirmation(_)
            ));
        }

        // 3. Valid DB + non-empty -wal + 0-byte -journal + 0-byte -shm -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-zero-journal-shm.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            fs::write(wal_sidecar_path(&db), b"wal-bytes").unwrap();
            fs::write(sidecar_path(&db, "-journal"), b"").unwrap();
            fs::write(sidecar_path(&db, "-shm"), b"").unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::RequiresManualConfirmation(_)
            ));
        }

        // 4. Missing main DB + non-empty -wal + non-empty -journal -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("missing-main-with-wal.db");
            fs::write(wal_sidecar_path(&db), b"wal-bytes").unwrap();
            fs::write(sidecar_path(&db, "-journal"), b"journal-bytes").unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::RequiresManualConfirmation(_)
            ));
        }

        // 5. Contrast: 0-byte -wal (or absent) + non-empty -journal -> Unreadable (needs recovery).
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("zero-wal-nonempty-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            fs::write(wal_sidecar_path(&db), b"").unwrap();
            fs::write(sidecar_path(&db, "-journal"), b"unrecovered-journal").unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::Unreadable(_)
            ));
        }
    }

    #[test]
    fn guidance_never_advises_removing_wal() {
        let db = PathBuf::from("/var/lib/netqmon/netqmon.db");
        let wal_err = LegacyV1Error::new(
            &db,
            LegacyV1Detection::RequiresManualConfirmation(
                "non-empty SQLite WAL sidecar '/var/lib/netqmon/netqmon.db-wal' (4096 bytes) exists".to_owned(),
            ),
        );
        let msg = wal_err.to_string();
        let lower = msg.to_ascii_lowercase();

        // Safe paths: stop all SQLite clients/writers (including netqmon), SQLite checkpoint,
        // or group backup (db + wal + shm + journal) to .v1.bak and clean path V2 init.
        assert!(lower.contains("netqmon"), "{msg}");
        assert!(msg.contains("sqlite3"), "{msg}");
        assert!(lower.contains("wal_checkpoint"), "{msg}");
        assert!(msg.contains(".v1.bak"), "{msg}");
        assert!(msg.contains("-wal"), "{msg}");
        assert!(msg.contains("-shm"), "{msg}");
        assert!(msg.contains("-journal"), "{msg}");
        assert!(lower.contains("clean path"), "{msg}");
        assert!(lower.contains("committed data"), "{msg}");
        assert!(lower.contains("prohibited"), "{msg}");

        // Must never advise removing/moving WAL alone to probe or continue using the main DB.
        for forbidden in [
            "remove the '-wal'",
            "remove '-wal'",
            "back up and remove",
            "remove the wal",
            "remove wal",
            "move the wal",
            "so the main database can be probed",
        ] {
            assert!(
                !lower.contains(forbidden),
                "guidance must not contain '{forbidden}': {msg}"
            );
        }

        // V1WithTraffic and Unreadable also mention full group backup including -journal.
        let v1_msg = format_legacy_v1_error(
            &db,
            &LegacyV1Detection::V1WithTraffic {
                tables: vec!["flow_sessions".to_owned()],
                rows: 42,
            },
        );
        assert!(v1_msg.contains(".v1.bak"), "{v1_msg}");
        assert!(v1_msg.contains("-journal"), "{v1_msg}");
        assert!(!v1_msg.to_ascii_lowercase().contains("back up and remove"));

        let unreadable_msg = format_legacy_v1_error(
            &db,
            &LegacyV1Detection::Unreadable("invalid SQLite magic header".to_owned()),
        );
        assert!(unreadable_msg.contains(".v1.bak"), "{unreadable_msg}");
        assert!(unreadable_msg.contains("-journal"), "{unreadable_msg}");
        assert!(
            !unreadable_msg
                .to_ascii_lowercase()
                .contains("back up and remove")
        );
    }

    #[test]
    fn corrupted_main_header_still_unreadable() {
        let probe_root = tempdir().unwrap();

        let sidecar_path = |db: &Path, suffix: &str| {
            let mut s = db.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };

        // Corrupted main DB header (with or without empty -wal / -journal / -shm) stays Unreadable.
        for with_empty_sidecars in [false, true] {
            let dir = tempdir().unwrap();
            let db = dir.path().join("corrupt-header.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let mut bytes = fs::read(&db).unwrap();
            bytes[0..16].copy_from_slice(b"CORRUPTED_HEADER");
            fs::write(&db, &bytes).unwrap();
            if with_empty_sidecars {
                fs::write(wal_sidecar_path(&db), b"").unwrap();
                fs::write(sidecar_path(&db, "-journal"), b"").unwrap();
                fs::write(sidecar_path(&db, "-shm"), b"stale-shm").unwrap();
            }
            let before_hash = sha256_file(&db);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(detection, LegacyV1Detection::Unreadable(_)),
                "expected Unreadable for corrupt main header, got {detection:?}"
            );
            let err =
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    StorageError::LegacyV1(LegacyV1Error {
                        detection: LegacyV1Detection::Unreadable(_),
                        ..
                    })
                ),
                "expected LegacyV1(Unreadable), got {err:?}"
            );
            assert_eq!(sha256_file(&db), before_hash);
        }

        // Truncated (< 100 bytes) main DB header stays Unreadable.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("truncated-header.db");
            fs::write(&db, b"SQLite format 3\0tiny").unwrap();
            let before_hash = sha256_file(&db);
            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::Unreadable(_)
            ));
            assert_eq!(sha256_file(&db), before_hash);
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_empty_wal_with_symlinked_journal_requires_manual_confirmation() {
        let probe_root = tempdir().unwrap();

        let sidecar_path = |db: &Path, suffix: &str| {
            let mut s = db.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };

        // 1. Non-empty -wal + symlinked -journal pointing to a real file -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-symlink-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            fs::write(&wal, b"non-empty-wal-payload").unwrap();

            let target = dir.path().join("external-journal.bin");
            fs::write(&target, b"journal-payload").unwrap();
            let journal = sidecar_path(&db, "-journal");
            std::os::unix::fs::symlink(&target, &journal).unwrap();

            let db_hash = sha256_file(&db);
            let wal_hash = sha256_file(&wal);

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "non-empty -wal with symlinked -journal must require manual confirmation, got {detection:?}"
            );
            let err =
                SqliteStorage::open_control_plane_with_probe_dir(&db, Some(probe_root.path()))
                    .unwrap_err();
            assert!(
                matches!(
                    err,
                    StorageError::LegacyV1(LegacyV1Error {
                        detection: LegacyV1Detection::RequiresManualConfirmation(_),
                        ..
                    })
                ),
                "expected LegacyV1(RequiresManualConfirmation), got {err:?}"
            );
            assert_eq!(sha256_file(&db), db_hash);
            assert_eq!(sha256_file(&wal), wal_hash);
        }

        // 2. Non-empty -wal + dangling symlinked -journal (and symlinked -shm) -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-dangling-symlink.db");
            create_legacy_v1_db(&db);
            fs::write(wal_sidecar_path(&db), b"wal-bytes").unwrap();
            std::os::unix::fs::symlink(
                dir.path().join("missing-target-journal"),
                sidecar_path(&db, "-journal"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                dir.path().join("missing-target-shm"),
                sidecar_path(&db, "-shm"),
            )
            .unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::RequiresManualConfirmation(_)
            ));
        }

        // 3. Contrast: 0-byte -wal (or absent) + symlinked -journal -> Unreadable.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("zero-wal-symlink-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            fs::write(wal_sidecar_path(&db), b"").unwrap();
            let target = dir.path().join("target.bin");
            fs::write(&target, b"j").unwrap();
            std::os::unix::fs::symlink(&target, sidecar_path(&db, "-journal")).unwrap();

            assert!(matches!(
                detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path())),
                LegacyV1Detection::Unreadable(_)
            ));
        }
    }

    #[test]
    fn non_empty_wal_with_unreadable_journal_metadata_requires_manual_confirmation() {
        let probe_root = tempdir().unwrap();

        let sidecar_path = |db: &Path, suffix: &str| {
            let mut s = db.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };

        // 1. Real filesystem: non-empty -wal + directory/chmod-000 -journal -> RequiresManualConfirmation.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-dir-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            fs::write(&wal, b"non-empty-wal").unwrap();
            let journal = sidecar_path(&db, "-journal");
            fs::create_dir(&journal).unwrap();
            #[cfg(unix)]
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o000)).unwrap();

            let detection = detect_legacy_v1_with_probe_dir(&db, Some(probe_root.path()));
            #[cfg(unix)]
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "non-empty -wal with non-regular/unreadable -journal must require manual confirmation, got {detection:?}"
            );
        }

        // 2. Simulated stat failure on -journal (and -shm) while -wal is non-empty ->
        //    RequiresManualConfirmation (never reaches -journal/-shm stat).
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-unstatable-journal.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            let journal = sidecar_path(&db, "-journal");
            let shm = sidecar_path(&db, "-shm");
            fs::write(&wal, b"wal-bytes").unwrap();
            fs::write(&journal, b"journal-bytes").unwrap();
            fs::write(&shm, b"shm-bytes").unwrap();

            let fail_journal_state = |p: &Path| {
                if p == journal || p == shm {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "simulated unreadable sidecar metadata",
                    ));
                }
                probe_file_state(p)
            };
            let hooks = ProbeStatHooks {
                symlink_metadata: &|p| fs::symlink_metadata(p),
                follow_metadata: &|p| fs::metadata(p),
                file_state: &fail_journal_state,
            };

            let (_, detection, _) =
                probe_database_with_hooks(&db, Some(probe_root.path()), None, hooks).unwrap();
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "expected RequiresManualConfirmation when -wal is non-empty, got {detection:?}"
            );

            // Contrast: 0-byte -wal with unreadable -journal metadata -> Unreadable.
            fs::write(&wal, b"").unwrap();
            let err = probe_database_with_hooks(&db, Some(probe_root.path()), None, hooks)
                .expect_err("0-byte WAL with unreadable -journal metadata must fail as Unreadable");
            assert!(
                matches!(err, ProbeError::Unreadable(_)),
                "expected Unreadable for unreadable -journal when WAL is empty, got {err:?}"
            );
        }

        // 3. Even when stat on -wal itself fails, confirming existence + non-empty via open/read
        //    still returns RequiresManualConfirmation without inspecting -journal.
        {
            let dir = tempdir().unwrap();
            let db = dir.path().join("wal-stat-fails-but-readable.db");
            drop(SqliteStorage::open_control_plane(&db).unwrap());
            let wal = wal_sidecar_path(&db);
            let journal = sidecar_path(&db, "-journal");
            fs::write(&wal, b"wal-data-readable").unwrap();
            fs::write(&journal, b"journal-bytes").unwrap();

            let fail_stat = |p: &Path| -> io::Result<fs::Metadata> {
                if p == wal || p == journal {
                    return Err(io::Error::other("simulated stat failure"));
                }
                fs::symlink_metadata(p)
            };
            let fail_file_state = |p: &Path| {
                if p == journal {
                    return Err(io::Error::other("simulated journal stat failure"));
                }
                probe_file_state(p)
            };
            let hooks = ProbeStatHooks {
                symlink_metadata: &fail_stat,
                follow_metadata: &fail_stat,
                file_state: &fail_file_state,
            };

            let (_, detection, _) =
                probe_database_with_hooks(&db, Some(probe_root.path()), None, hooks).unwrap();
            assert!(
                matches!(detection, LegacyV1Detection::RequiresManualConfirmation(_)),
                "confirmed non-empty WAL via read fallback must require manual confirmation, got {detection:?}"
            );
        }
    }

    #[test]
    fn guidance_requires_stopping_sqlite_before_group_backup() {
        let db = PathBuf::from("/var/lib/netqmon/netqmon.db");
        let cases = [
            (
                "RequiresManualConfirmation",
                format_legacy_v1_error(
                    &db,
                    &LegacyV1Detection::RequiresManualConfirmation(
                        "non-empty SQLite WAL sidecar exists".to_owned(),
                    ),
                ),
            ),
            (
                "V1WithTraffic",
                format_legacy_v1_error(
                    &db,
                    &LegacyV1Detection::V1WithTraffic {
                        tables: vec!["flow_sessions".to_owned()],
                        rows: 10,
                    },
                ),
            ),
            (
                "Unreadable",
                format_legacy_v1_error(
                    &db,
                    &LegacyV1Detection::Unreadable("invalid SQLite magic header".to_owned()),
                ),
            ),
            (
                "Unreadable(ENOSPC)",
                format_legacy_v1_error(
                    &db,
                    &LegacyV1Detection::Unreadable("ENOSPC: no space left on device".to_owned()),
                ),
            ),
        ];

        for (label, msg) in cases {
            let lower = msg.to_ascii_lowercase();
            assert!(
                lower.contains("stop") && lower.contains("netqmon"),
                "{label} guidance must require stopping SQLite clients/writers (including netqmon) first: {msg}"
            );
            assert!(
                lower.contains("point in time") || lower.contains("together"),
                "{label} guidance must require capturing the group together: {msg}"
            );
            assert!(
                lower.contains("group")
                    && msg.contains("-wal")
                    && msg.contains("-shm")
                    && msg.contains("-journal"),
                "{label} guidance must require backing up db+wal+shm+journal together as a group: {msg}"
            );
            assert!(
                lower.contains("sha256"),
                "{label} guidance must require per-file sha256 verification: {msg}"
            );
            assert!(
                lower.contains("v2"),
                "{label} guidance must state V2 initialization only proceeds after verification: {msg}"
            );
        }
    }
}
