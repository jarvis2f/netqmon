use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, fs};

use netqmon_geo::{GeoDatabaseMetadata, inspect_database, validate_mmdb_file};
use reqwest::Url;
use reqwest::blocking::{Client, Response};
use serde::{Deserialize, Serialize};

pub const DEFAULT_CITY_SOURCE: &str =
    "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-City.mmdb";
pub const DEFAULT_ASN_SOURCE: &str =
    "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-ASN.mmdb";
pub const GEOLITE_ATTRIBUTION: &str =
    "GeoLite2 data created by MaxMind / P3TERX mirror (https://github.com/P3TERX/GeoLite.mmdb)";
pub const CITY_FILENAME: &str = "GeoLite2-City.mmdb";
pub const ASN_FILENAME: &str = "GeoLite2-ASN.mmdb";

// Backward compatibility aliases
#[allow(dead_code)]
pub const DEFAULT_COUNTRY_SOURCE: &str = DEFAULT_CITY_SOURCE;
#[allow(dead_code)]
pub const COUNTRY_FILENAME: &str = CITY_FILENAME;
#[allow(dead_code)]
pub const DB_IP_ATTRIBUTION: &str = GEOLITE_ATTRIBUTION;

const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
static UPDATE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug)]
pub(crate) enum GeoUpdateError {
    AlreadyRunning,
    Partial {
        directory: PathBuf,
        updated: Vec<String>,
        failed: String,
        reason: String,
    },
    Other(String),
}

impl fmt::Display for GeoUpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning => f.write_str("Geo database update already in progress"),
            Self::Partial {
                directory,
                updated,
                failed,
                reason,
            } => write!(
                f,
                "{} already updated on disk in {}; {failed} update failed: {reason}",
                updated.join(", "),
                directory.display()
            ),
            Self::Other(message) => f.write_str(message),
        }
    }
}

/// Held until the newly published files have been reloaded by the caller.
pub(crate) struct GeoUpdateGuard {
    _lock: MutexGuard<'static, ()>,
}

impl GeoUpdateGuard {
    pub(crate) fn try_acquire() -> Result<Self, GeoUpdateError> {
        let lock = match UPDATE_LOCK.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Err(GeoUpdateError::AlreadyRunning),
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        Ok(Self { _lock: lock })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeoDatabaseItem {
    pub filename: String,
    pub installed: bool,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub build_date: Option<String>,
    pub file_size_bytes: u64,
    pub last_modified_unix_s: Option<u64>,
    pub record_count: Option<u32>,
    pub source_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeoStatusResponse {
    pub enabled: bool,
    pub directory: String,
    pub databases: Vec<GeoDatabaseItem>,
    pub attribution: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeoUpdateResult {
    pub success: bool,
    pub message: String,
    pub updated_files: Vec<String>,
    pub status: GeoStatusResponse,
}

/// Returns the current Geo status and database inventory for `directory`.
pub fn get_geo_status(directory: &Path, enabled: bool) -> GeoStatusResponse {
    let city_source = std::env::var("NETQMON_GEO_CITY_URL")
        .or_else(|_| std::env::var("NETQMON_GEO_COUNTRY_URL"))
        .unwrap_or_else(|_| DEFAULT_CITY_SOURCE.to_owned());
    let asn_source =
        std::env::var("NETQMON_GEO_ASN_URL").unwrap_or_else(|_| DEFAULT_ASN_SOURCE.to_owned());

    let city_path = directory.join(CITY_FILENAME);
    let asn_path = directory.join(ASN_FILENAME);

    let city_meta = inspect_database(&city_path);
    let asn_meta = inspect_database(&asn_path);

    let mut databases = Vec::new();

    databases.push(build_item(CITY_FILENAME, &city_source, city_meta.as_ref()));
    databases.push(build_item(ASN_FILENAME, &asn_source, asn_meta.as_ref()));

    // Also scan directory for any other *.mmdb files that are not the two standard ones
    if let Ok(entries) = fs::read_dir(directory) {
        let mut others = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mmdb"))
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n != CITY_FILENAME && n != ASN_FILENAME)
            })
            .collect::<Vec<_>>();
        others.sort();
        for other_path in others {
            if let Some(filename) = other_path.file_name().and_then(|n| n.to_str()) {
                let meta = inspect_database(&other_path);
                databases.push(build_item(filename, "custom", meta.as_ref()));
            }
        }
    }

    GeoStatusResponse {
        enabled,
        directory: directory.display().to_string(),
        databases,
        attribution: GEOLITE_ATTRIBUTION.to_owned(),
    }
}

fn build_item(
    filename: &str,
    source_url: &str,
    meta: Option<&GeoDatabaseMetadata>,
) -> GeoDatabaseItem {
    if let Some(meta) = meta {
        let build_date = meta.build_epoch.and_then(format_epoch);
        GeoDatabaseItem {
            filename: filename.to_owned(),
            installed: true,
            database_type: meta.database_type.clone(),
            build_epoch: meta.build_epoch,
            build_date,
            file_size_bytes: meta.file_size_bytes,
            last_modified_unix_s: meta.last_modified_unix_s,
            record_count: meta.record_count,
            source_url: source_url.to_owned(),
        }
    } else {
        GeoDatabaseItem {
            filename: filename.to_owned(),
            installed: false,
            database_type: None,
            build_epoch: None,
            build_date: None,
            file_size_bytes: 0,
            last_modified_unix_s: None,
            record_count: None,
            source_url: source_url.to_owned(),
        }
    }
}

fn format_epoch(epoch: u64) -> Option<String> {
    use std::time::{Duration, UNIX_EPOCH};
    let system_time = UNIX_EPOCH.checked_add(Duration::from_secs(epoch))?;
    let datetime: ChronoFreeFormat = system_time.into();
    Some(format!(
        "{:04}-{:02}-{:02}",
        datetime.year, datetime.month, datetime.day
    ))
}

struct ChronoFreeFormat {
    year: i32,
    month: u32,
    day: u32,
}

impl From<std::time::SystemTime> for ChronoFreeFormat {
    fn from(time: std::time::SystemTime) -> Self {
        let secs = time
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
        let (y, m, d) = days_to_date(days);
        Self {
            year: y,
            month: m,
            day: d,
        }
    }
}

// Convert days since UNIX epoch (1970-01-01) to (year, month, day)
fn days_to_date(days_since_epoch: i64) -> (i32, u32, u32) {
    let days = days_since_epoch + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let doe = u32::try_from(days - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i64::from(yoe) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        i32::try_from(y).unwrap_or(if y.is_negative() { i32::MIN } else { i32::MAX }),
        m,
        d,
    )
}

#[allow(dead_code)]
/// Downloads and updates both GeoLite2-City and GeoLite2-ASN databases into `directory`.
pub fn update_geo_databases(directory: &Path) -> Result<(PathBuf, Vec<String>), String> {
    let city_source = std::env::var("NETQMON_GEO_CITY_URL")
        .or_else(|_| std::env::var("NETQMON_GEO_COUNTRY_URL"))
        .unwrap_or_else(|_| DEFAULT_CITY_SOURCE.to_owned());
    let asn_source =
        std::env::var("NETQMON_GEO_ASN_URL").unwrap_or_else(|_| DEFAULT_ASN_SOURCE.to_owned());
    let guard = GeoUpdateGuard::try_acquire().map_err(|error| error.to_string())?;
    update_geo_databases_with_urls(directory, &city_source, &asn_source, &guard)
        .map_err(|error| error.to_string())
}

/// Downloads and updates both databases using explicit sources.
pub(crate) fn update_geo_databases_with_urls(
    directory: &Path,
    city_source: &str,
    asn_source: &str,
    _guard: &GeoUpdateGuard,
) -> Result<(PathBuf, Vec<String>), GeoUpdateError> {
    let target_dir: PathBuf = match fs::create_dir_all(directory) {
        Ok(()) => directory.to_path_buf(),
        Err(e)
            if e.raw_os_error() == Some(30)
                || e.kind() == std::io::ErrorKind::PermissionDenied
                || e.kind() == std::io::ErrorKind::ReadOnlyFilesystem =>
        {
            let fallback = if Path::new("target").is_dir() {
                PathBuf::from("target/geo")
            } else {
                std::env::temp_dir().join("netqmon-geo")
            };
            tracing::warn!(
                original = %directory.display(),
                fallback = %fallback.display(),
                error = %e,
                "configured geo directory is read-only or permission denied; falling back to writable directory"
            );
            fs::create_dir_all(&fallback).map_err(|err| {
                GeoUpdateError::Other(format!(
                    "cannot create directory {} ({e}) and fallback {} failed: {err}",
                    directory.display(),
                    fallback.display()
                ))
            })?;
            fallback
        }
        Err(e) => {
            return Err(GeoUpdateError::Other(format!(
                "cannot create directory {}: {e}",
                directory.display()
            )));
        }
    };

    let client = Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| GeoUpdateError::Other(format!("failed to build HTTP client: {e}")))?;

    // 1. Download and update City DB
    tracing::info!(source = %city_source, "updating GeoLite2-City database");
    download_and_install_db(&client, city_source, &target_dir, CITY_FILENAME, "city")
        .map_err(GeoUpdateError::Other)?;

    // 2. Download and update ASN DB
    tracing::info!(source = %asn_source, "updating GeoLite2-ASN database");
    let mut updated = vec![CITY_FILENAME.to_owned()];
    if let Err(reason) =
        download_and_install_db(&client, asn_source, &target_dir, ASN_FILENAME, "asn")
    {
        return Err(GeoUpdateError::Partial {
            directory: target_dir,
            updated,
            failed: ASN_FILENAME.to_owned(),
            reason,
        });
    }

    updated.push(ASN_FILENAME.to_owned());
    Ok((target_dir, updated))
}

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

struct TempFile {
    path: PathBuf,
    published: bool,
}

impl TempFile {
    fn create(directory: &Path, filename: &str) -> Result<(Self, fs::File), String> {
        static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let counter = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!(".netqmon-{filename}.{pid}.{nanos}.{counter}.tmp"));
        let file = fs::File::create_new(&path)
            .map_err(|e| format!("failed to create temp file {}: {e}", path.display()))?;
        Ok((
            Self {
                path,
                published: false,
            },
            file,
        ))
    }

    fn publish(
        mut self,
        target: &Path,
        sync_directory: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), String> {
        fs::rename(&self.path, target)
            .map_err(|e| format!("failed to replace {}: {e}", target.display()))?;
        self.published = true;

        // Rename commits the new database. A directory sync failure only
        // affects crash durability, so the caller can still reload it.
        if let Err(error) = sync_directory() {
            tracing::warn!(
                path = %target.display(),
                %error,
                "Geo database installed, but failed to sync its directory"
            );
        }
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        if let Err(error) = fs::remove_file(&self.path) {
            tracing::warn!(path = %self.path.display(), %error, "failed to remove Geo temporary file");
        }
    }
}

fn download_and_install_db(
    client: &Client,
    source_url: &str,
    directory: &Path,
    target_filename: &str,
    kind: &str,
) -> Result<(), String> {
    let (response, prefix) = open_download(client, source_url, kind)?;
    let download_url = response.url().to_string();
    tracing::info!(%download_url, "resolved download URL");
    let mut reader = prefix.as_slice().chain(response);
    install_stream_to_db(&mut reader, directory, target_filename, &download_url)
}

fn fetch_download(client: &Client, url: &str) -> Result<Response, reqwest::Error> {
    client
        .get(url)
        .header("Referer", "https://db-ip.com/")
        .header(
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .send()?
        .error_for_status()
}

fn install_stream_to_db<R: Read>(
    reader: &mut R,
    directory: &Path,
    target_filename: &str,
    source_label: &str,
) -> Result<(), String> {
    let target_path = directory.join(target_filename);
    let (download, mut download_file) = TempFile::create(directory, target_filename)?;
    write_stream_to_file(reader, &mut download_file, &download.path, source_label)?;

    let prepared = if is_gzip_file(&download.path)? {
        drop(download_file);
        decompress_gzip_file(&download.path, directory, target_filename)?
    } else {
        download_file
            .sync_all()
            .map_err(|e| format!("failed to sync temp file: {e}"))?;
        drop(download_file);
        download
    };

    // Validate after closing the writer and before publishing the new inode.
    validate_mmdb_file(&prepared.path)
        .map_err(|e| format!("downloaded data is not a valid MMDB database: {e}"))?;

    prepared.publish(&target_path, || fs::File::open(directory)?.sync_all())?;

    tracing::info!(path = %target_path.display(), "successfully installed Geo database");
    Ok(())
}

fn write_stream_to_file<R: Read>(
    reader: &mut R,
    file: &mut fs::File,
    dest: &Path,
    source_label: &str,
) -> Result<(), String> {
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed reading bytes from {source_label}: {e}"))?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])
            .map_err(|e| format!("failed to write to temp file {}: {e}", dest.display()))?;
    }
    file.flush()
        .map_err(|e| format!("failed to flush temp file {}: {e}", dest.display()))?;
    Ok(())
}

fn copy_in_chunks<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(())
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn is_gzip_file(path: &Path) -> Result<bool, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut header = [0u8; 2];
    let mut read_len = 0;
    while read_len < header.len() {
        match file.read(&mut header[read_len..]) {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(format!(
                    "failed to read header from {}: {e}",
                    path.display()
                ));
            }
        }
    }
    Ok(is_gzip(&header[..read_len]))
}

fn spawn_gzip_decompress(source: &Path) -> Result<Child, String> {
    let input = fs::File::open(source)
        .map_err(|e| format!("failed to open {} for decompression: {e}", source.display()))?;
    match Command::new("gzip")
        .arg("-dc")
        .stdin(Stdio::from(input))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => Ok(child),
        Err(gzip_err) => {
            let fallback_input = fs::File::open(source).map_err(|e| {
                format!("failed to open {} for decompression: {e}", source.display())
            })?;
            Command::new("gunzip")
                .arg("-c")
                .stdin(Stdio::from(fallback_input))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|gunzip_err| {
                    format!(
                        "failed to execute gzip ({gzip_err}) or gunzip ({gunzip_err}) command for decompression"
                    )
                })
        }
    }
}

fn decompress_gzip_file(
    source: &Path,
    directory: &Path,
    target_filename: &str,
) -> Result<TempFile, String> {
    decompress_with(directory, target_filename, || spawn_gzip_decompress(source))
}

fn decompress_with(
    directory: &Path,
    target_filename: &str,
    spawn: impl FnOnce() -> Result<Child, String>,
) -> Result<TempFile, String> {
    let (temp, mut output_file) = TempFile::create(directory, target_filename)?;
    let mut child = spawn()?;

    let mut stderr_reader = None;
    let status = (|| {
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "gzip stdout pipe was not captured".to_owned())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "gzip stderr pipe was not captured".to_owned())?;
        stderr_reader = Some(
            thread::Builder::new()
                .name("geo-gzip-stderr".to_owned())
                .spawn(move || read_gzip_stderr(stderr))
                .map_err(|e| format!("failed to start gzip stderr reader: {e}"))?,
        );
        copy_in_chunks(&mut stdout, &mut output_file).map_err(|e| {
            format!(
                "failed to stream gzip output to {}: {e}",
                temp.path.display()
            )
        })?;
        drop(stdout);
        child
            .wait()
            .map_err(|e| format!("failed waiting for gzip process: {e}"))
    })();
    if status.is_err() {
        drop(child.stdout.take());
        drop(child.stderr.take());
        let _ = child.kill();
        let _ = child.wait();
    }
    let diagnostic = stderr_reader.map(thread::JoinHandle::join);
    let status = status?;
    let diagnostic = diagnostic
        .ok_or_else(|| "gzip stderr reader did not start".to_owned())?
        .map_err(|_| "gzip stderr reader panicked".to_owned())?
        .map_err(|e| format!("failed reading gzip stderr: {e}"))?;
    if !status.success() {
        return Err(format!(
            "gzip decompression failed ({status}): {diagnostic}"
        ));
    }

    output_file
        .sync_all()
        .map_err(|e| format!("failed to sync temp file: {e}"))?;

    drop(output_file);
    Ok(temp)
}

fn read_gzip_stderr(mut stderr: impl Read) -> io::Result<String> {
    const LIMIT: u64 = 4 * 1024;
    let mut retained = Vec::new();
    stderr.by_ref().take(LIMIT).read_to_end(&mut retained)?;
    let discarded = io::copy(&mut stderr, &mut io::sink())?;
    let mut diagnostic = String::from_utf8_lossy(&retained).into_owned();
    if discarded != 0 {
        diagnostic.push_str(" [stderr truncated]");
    }
    Ok(diagnostic)
}

fn open_download(
    client: &Client,
    source_url: &str,
    kind: &str,
) -> Result<(Response, Vec<u8>), String> {
    let fetch = |url: &str| {
        fetch_download(client, url).map_err(|e| format!("HTTP request to {url} failed: {e}"))
    };
    if Url::parse(source_url).is_ok_and(|url| has_database_extension(&url)) {
        return Ok((fetch(source_url)?, Vec::new()));
    }

    let mirror = if kind == "city" || kind == "country" {
        DEFAULT_CITY_SOURCE
    } else {
        DEFAULT_ASN_SOURCE
    };
    let probe = fetch(source_url).and_then(|mut response| {
        if has_database_extension(response.url()) || has_database_content_type(&response) {
            return Ok((response, None));
        }

        // An unclassified response gets one bounded probe. Replay these bytes if it is a database.
        let mut prefix = Vec::new();
        response
            .by_ref()
            .take(STREAM_CHUNK_SIZE as u64)
            .read_to_end(&mut prefix)
            .map_err(|e| format!("failed reading page from {source_url}: {e}"))?;
        Ok((response, Some(prefix)))
    });
    let link = match probe {
        Ok((response, None)) => return Ok((response, Vec::new())),
        Ok((response, Some(prefix))) => {
            if is_gzip(&prefix)
                || prefix
                    .windows(MMDB_MARKER.len())
                    .any(|bytes| bytes == MMDB_MARKER)
            {
                return Ok((response, prefix));
            }
            extract_mmdb_download_link(&String::from_utf8_lossy(&prefix), kind)
        }
        Err(error) => {
            tracing::warn!(source_url, mirror, %error, "fetching Geo source failed; falling back to mirror");
            None
        }
    };
    Ok((fetch(link.as_deref().unwrap_or(mirror))?, Vec::new()))
}

const MMDB_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

fn has_database_extension(url: &Url) -> bool {
    url.path().rsplit_once('.').is_some_and(|(_, extension)| {
        extension.eq_ignore_ascii_case("mmdb") || extension.eq_ignore_ascii_case("gz")
    })
}

fn has_database_content_type(response: &Response) -> bool {
    response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let media_type = value.split(';').next().unwrap_or_default().trim();
            [
                "application/octet-stream",
                "application/gzip",
                "application/x-gzip",
                "application/vnd.maxmind.maxmind-db",
                "application/x-maxmind-db",
            ]
            .iter()
            .any(|expected| media_type.eq_ignore_ascii_case(expected))
        })
}

fn extract_mmdb_download_link(html: &str, kind: &str) -> Option<String> {
    // Pattern looking for https://download.db-ip.com/free/dbip-{kind}-lite-YYYY-MM.mmdb.gz
    let pattern = format!("dbip-{kind}-lite-");
    let mut search_idx = 0;
    while let Some(idx) = html[search_idx..].find(&pattern) {
        let abs_idx = search_idx + idx;
        // find starting quote of href
        let href_start = html[..abs_idx].rfind(['\'', '"'])?;
        let href_end = html[abs_idx..]
            .find(['\'', '"'])
            .map(|offset| abs_idx + offset)?;
        let url_candidate = &html[href_start + 1..href_end];
        if url_candidate.to_ascii_lowercase().ends_with(".mmdb.gz")
            || has_mmdb_extension(url_candidate)
        {
            if url_candidate.starts_with("http") {
                return Some(url_candidate.to_owned());
            }
            if url_candidate.starts_with('/') {
                return Some(format!("https://db-ip.com{url_candidate}"));
            }
        }
        search_idx = abs_idx + pattern.len();
    }
    None
}

#[allow(dead_code)]
fn fallback_predicted_url(kind: &str) -> String {
    let now = std::time::SystemTime::now();
    let date: ChronoFreeFormat = now.into();
    format!(
        "https://download.db-ip.com/free/dbip-{kind}-lite-{:04}-{:02}.mmdb.gz",
        date.year, date.month
    )
}

fn has_mmdb_extension(url: &str) -> bool {
    Path::new(url)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("mmdb"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use netqmon_geo::{GeoProvider, LocalDbProvider};
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, TcpStream};

    // Serialize tests that exercise the process-wide update lock.
    pub(crate) static GEO_UPDATE_TEST_LOCK: tokio::sync::Mutex<()> =
        tokio::sync::Mutex::const_new(());

    #[test]
    fn test_extract_mmdb_download_link() {
        let sample_html = r#"
        <div class="card">
            <a href='https://download.db-ip.com/free/dbip-country-lite-2026-09.csv.gz'>CSV</a>
            <a href='https://download.db-ip.com/free/dbip-country-lite-2026-09.mmdb.gz' class='btn'>MMDB</a>
        </div>
        "#;
        let link = extract_mmdb_download_link(sample_html, "country");
        assert_eq!(
            link.as_deref(),
            Some("https://download.db-ip.com/free/dbip-country-lite-2026-09.mmdb.gz")
        );
    }

    fn http_fixture() -> (TcpListener, String, Client) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        (listener, base_url, client)
    }

    fn accept_http_request(listener: &TcpListener, path: &str) -> TcpStream {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim_end(), format!("GET {path} HTTP/1.1"));
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        stream
    }

    fn write_http_header(stream: &mut TcpStream, content_type: &str, len: usize) {
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    }

    #[test]
    fn geo_direct_download_uses_url_path_and_skips_probe() {
        for path in ["/country.MMDB?token=fixture", "/country.GZ?token=fixture"] {
            let (listener, base_url, client) = http_fixture();
            let server = thread::spawn(move || {
                let mut stream = accept_http_request(&listener, path);
                write_http_header(&mut stream, "text/html", 4);
                stream.write_all(b"body").unwrap();
            });
            let (mut response, prefix) =
                open_download(&client, &format!("{base_url}{path}#fragment"), "city").unwrap();
            assert!(prefix.is_empty());
            let mut body = Vec::new();
            response.read_to_end(&mut body).unwrap();
            assert_eq!(body, b"body");
            server.join().unwrap();
        }
    }

    #[test]
    fn geo_oversized_html_probe_only_reads_the_first_chunk() {
        let (listener, base_url, client) = http_fixture();
        let source_path = "/source?name=city.mmdb";
        let html = format!("<a href=\"{base_url}/dbip-city-lite-fixture.mmdb\">MMDB</a>");
        let expected = build_minimal_valid_mmdb("Bounded page");
        let mmdb = expected.clone();
        let server = thread::spawn(move || {
            let mut page = accept_http_request(&listener, source_path);
            write_http_header(&mut page, "text/html", STREAM_CHUNK_SIZE * 2);
            let mut prefix = html.into_bytes();
            prefix.resize(STREAM_CHUNK_SIZE, b' ');
            page.write_all(&prefix).unwrap();
            // The rest of the page is deliberately withheld until the client follows the link.
            let mut download = accept_http_request(&listener, "/dbip-city-lite-fixture.mmdb");
            write_http_header(&mut download, "application/octet-stream", mmdb.len());
            download.write_all(&mmdb).unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        download_and_install_db(
            &client,
            &format!("{base_url}{source_path}"),
            dir.path(),
            CITY_FILENAME,
            "city",
        )
        .unwrap();
        assert_eq!(fs::read(dir.path().join(CITY_FILENAME)).unwrap(), expected);
        server.join().unwrap();
    }

    #[test]
    fn geo_extensionless_database_reuses_response_and_preserves_probed_bytes() {
        let mmdb = build_minimal_valid_mmdb("Single request");
        let mut large_mmdb = mmdb.clone();
        let marker = large_mmdb
            .windows(MMDB_MARKER.len())
            .position(|bytes| bytes == MMDB_MARKER)
            .unwrap();
        large_mmdb.splice(marker..marker, vec![0; STREAM_CHUNK_SIZE * 2]);
        let compressed = gzip_compress(&mmdb);
        for (content_type, body, expected) in [
            ("application/octet-stream", large_mmdb.clone(), large_mmdb),
            ("text/plain", mmdb.clone(), mmdb.clone()),
            ("text/plain", compressed, mmdb),
        ] {
            let (listener, base_url, client) = http_fixture();
            let server = thread::spawn(move || {
                let mut stream = accept_http_request(&listener, "/download");
                write_http_header(&mut stream, content_type, body.len());
                stream.write_all(&body).unwrap();
            });
            let dir = tempfile::tempdir().unwrap();
            download_and_install_db(
                &client,
                &format!("{base_url}/download"),
                dir.path(),
                CITY_FILENAME,
                "city",
            )
            .unwrap();
            assert_eq!(fs::read(dir.path().join(CITY_FILENAME)).unwrap(), expected);
            server.join().unwrap();
        }
    }

    #[test]
    fn geo_startup_warning_does_not_imply_an_enabled_provider_was_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join(CITY_FILENAME),
            build_minimal_valid_mmdb("Available"),
        )
        .unwrap();
        fs::write(dir.path().join(ASN_FILENAME), b"invalid ASN database").unwrap();
        let load = LocalDbProvider::load(dir.path());
        assert!(load.provider.is_enabled());
        assert_eq!(load.warnings.len(), 1);
        assert!(!crate::GEO_DATABASE_WARNING.contains("skipped"));
    }

    #[test]
    fn test_days_to_date() {
        let epoch = 1_788_307_200; // approx 2026-09-02
        let days = epoch / 86_400;
        let (y, m, _d) = days_to_date(days);
        assert_eq!(y, 2026);
        assert_eq!(m, 9);
    }

    fn gzip_compress(bytes: &[u8]) -> Vec<u8> {
        let mut child = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("gzip must be available");
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        output.stdout
    }

    #[cfg(unix)]
    #[test]
    fn geo_gzip_output_creation_failure_does_not_start_child() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        // Root can bypass the directory's mode bits, so use a non-directory in that case.
        let probe = locked.join("permission-check");
        let output_dir = if fs::File::create(&probe).is_ok() {
            &probe
        } else {
            &locked
        };
        let result = decompress_with(output_dir, CITY_FILENAME, || {
            panic!("gzip started before creating the output")
        });
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        let Err(error) = result else {
            panic!("unexpected output file");
        };
        assert!(error.contains("failed to create temp file"), "{error}");
    }

    #[test]
    fn geo_gzip_drains_large_stderr_while_streaming_stdout() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let dir = tempfile::tempdir().unwrap();
        let worker = thread::spawn(move || {
            let result = decompress_with(dir.path(), CITY_FILENAME, || {
                Command::new("sh")
                    .args([
                        "-c",
                        "head -c 1048576 /dev/zero >&2; printf 'output'; exit 7",
                    ])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| e.to_string())
            });
            let Err(error) = result else {
                panic!("fake gzip succeeded despite exit 7");
            };
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            sender.send(error).unwrap();
        });
        let error = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("gzip blocked on stderr");
        assert!(error.contains("gzip decompression failed"), "{error}");
        assert!(error.ends_with("[stderr truncated]"), "{error}");
        assert!(error.len() < 5 * 1024);
        worker.join().unwrap();
    }

    fn push_mmdb_str(buf: &mut Vec<u8>, value: &str) {
        let len = value.len();
        assert!(len < 29);
        buf.push(0x40 | u8::try_from(len).unwrap());
        buf.extend_from_slice(value.as_bytes());
    }

    fn push_mmdb_map_header(buf: &mut Vec<u8>, count: usize) {
        assert!(count < 29);
        buf.push(0xe0 | u8::try_from(count).unwrap());
    }

    fn push_mmdb_uint16(buf: &mut Vec<u8>, value: u16) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let slice = &bytes[start..];
        buf.push(0xa0 | u8::try_from(slice.len()).unwrap());
        buf.extend_from_slice(slice);
    }

    fn push_mmdb_uint32(buf: &mut Vec<u8>, value: u32) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let slice = &bytes[start..];
        buf.push(0xc0 | u8::try_from(slice.len()).unwrap());
        buf.extend_from_slice(slice);
    }

    fn push_mmdb_uint64(buf: &mut Vec<u8>, value: u64) {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let slice = &bytes[start..];
        buf.push(u8::try_from(slice.len()).unwrap());
        buf.push(2);
        buf.extend_from_slice(slice);
    }

    pub(crate) fn build_minimal_valid_mmdb(city: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x00, 0x11, 0x00, 0x00, 0x11]);
        buf.extend_from_slice(&[0u8; 16]);
        push_mmdb_map_header(&mut buf, 1);
        push_mmdb_str(&mut buf, "city");
        push_mmdb_map_header(&mut buf, 1);
        push_mmdb_str(&mut buf, "names");
        push_mmdb_map_header(&mut buf, 1);
        push_mmdb_str(&mut buf, "en");
        push_mmdb_str(&mut buf, city);
        buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        push_mmdb_map_header(&mut buf, 9);
        push_mmdb_str(&mut buf, "binary_format_major_version");
        push_mmdb_uint16(&mut buf, 2);
        push_mmdb_str(&mut buf, "binary_format_minor_version");
        push_mmdb_uint16(&mut buf, 0);
        push_mmdb_str(&mut buf, "build_epoch");
        push_mmdb_uint64(&mut buf, 1_700_000_000);
        push_mmdb_str(&mut buf, "database_type");
        push_mmdb_str(&mut buf, "GeoLite2-City");
        push_mmdb_str(&mut buf, "description");
        push_mmdb_map_header(&mut buf, 1);
        push_mmdb_str(&mut buf, "en");
        push_mmdb_str(&mut buf, "test fixture");
        push_mmdb_str(&mut buf, "ip_version");
        push_mmdb_uint16(&mut buf, 4);
        push_mmdb_str(&mut buf, "languages");
        buf.push(1);
        buf.push(4);
        push_mmdb_str(&mut buf, "en");
        push_mmdb_str(&mut buf, "node_count");
        push_mmdb_uint32(&mut buf, 1);
        push_mmdb_str(&mut buf, "record_size");
        push_mmdb_uint16(&mut buf, 24);
        buf
    }

    fn assert_only_database(directory: &Path, filename: &str) {
        let mut entries = fs::read_dir(directory).unwrap();
        assert_eq!(entries.next().unwrap().unwrap().file_name(), filename);
        assert!(
            entries.next().is_none(),
            "unexpected files in {directory:?}"
        );
    }

    #[test]
    fn test_is_gzip_boundaries() {
        assert!(!is_gzip(&[]));
        assert!(!is_gzip(&[0x1f]));
        assert!(!is_gzip(&[0x8b]));
        assert!(!is_gzip(&[0x1f, 0x00]));
        assert!(!is_gzip(&[0x00, 0x8b]));
        assert!(is_gzip(&[0x1f, 0x8b]));
        assert!(is_gzip(&[0x1f, 0x8b, 0x08]));

        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        let one_byte = dir.path().join("one");
        let two_bytes = dir.path().join("two");
        let non_gzip = dir.path().join("plain");
        fs::write(&empty, b"").unwrap();
        fs::write(&one_byte, [0x1f]).unwrap();
        fs::write(&two_bytes, [0x1f, 0x8b]).unwrap();
        fs::write(&non_gzip, b"MMDB").unwrap();

        assert!(!is_gzip_file(&empty).unwrap());
        assert!(!is_gzip_file(&one_byte).unwrap());
        assert!(is_gzip_file(&two_bytes).unwrap());
        assert!(!is_gzip_file(&non_gzip).unwrap());
    }

    #[test]
    fn test_gzip_streaming_decompression_matches_bytes() {
        // Exceed STREAM_CHUNK_SIZE (64 KiB) to exercise multi-chunk streaming copy.
        let original: Vec<u8> = (0..150_000)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let compressed = gzip_compress(&original);
        assert!(is_gzip(&compressed));

        let dir = tempfile::tempdir().unwrap();
        let download_path = dir.path().join(".netqmon-test.download.tmp");
        fs::write(&download_path, &compressed).unwrap();

        assert!(is_gzip_file(&download_path).unwrap());
        let temp = decompress_gzip_file(&download_path, dir.path(), CITY_FILENAME).unwrap();

        let decompressed = fs::read(&temp.path).unwrap();
        assert_eq!(decompressed, original);
    }

    #[test]
    fn test_invalid_mmdb_fails_and_cleans_up_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target_filename = "GeoLite2-City.mmdb";
        let target_path = dir.path().join(target_filename);

        fs::write(&target_path, b"existing valid db").unwrap();

        // 1. Uncompressed invalid MMDB
        let mut raw_cursor = std::io::Cursor::new(b"not a valid mmdb database".as_slice());
        let err = install_stream_to_db(
            &mut raw_cursor,
            dir.path(),
            target_filename,
            "test://invalid-raw",
        )
        .unwrap_err();
        assert!(
            err.contains("not a valid MMDB database"),
            "unexpected error: {err}"
        );
        assert_only_database(dir.path(), target_filename);
        assert_eq!(fs::read(&target_path).unwrap(), b"existing valid db");

        // 2. Gzipped invalid MMDB
        let compressed_invalid = gzip_compress(b"gzipped but not an mmdb");
        let mut gz_cursor = std::io::Cursor::new(compressed_invalid);
        let err = install_stream_to_db(
            &mut gz_cursor,
            dir.path(),
            target_filename,
            "test://invalid-gz",
        )
        .unwrap_err();
        assert!(
            err.contains("not a valid MMDB database"),
            "unexpected error: {err}"
        );
        assert_only_database(dir.path(), target_filename);
        assert_eq!(fs::read(&target_path).unwrap(), b"existing valid db");

        // 3. Corrupt gzip stream
        let mut corrupt_gz = std::io::Cursor::new([0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff]);
        let err = install_stream_to_db(
            &mut corrupt_gz,
            dir.path(),
            target_filename,
            "test://corrupt-gz",
        )
        .unwrap_err();
        assert!(
            err.contains("gzip decompression failed"),
            "unexpected error: {err}"
        );
        assert_only_database(dir.path(), target_filename);
        assert_eq!(fs::read(&target_path).unwrap(), b"existing valid db");
    }

    #[test]
    fn test_valid_mmdb_stream_install_raw_and_gzip() {
        let dir = tempfile::tempdir().unwrap();
        let target_filename = "GeoLite2-City.mmdb";
        let target_path = dir.path().join(target_filename);
        let mmdb_bytes = build_minimal_valid_mmdb("Seattle");

        // Raw install
        let mut raw_cursor = std::io::Cursor::new(&mmdb_bytes);
        install_stream_to_db(&mut raw_cursor, dir.path(), target_filename, "test://raw").unwrap();
        assert_only_database(dir.path(), target_filename);
        assert_eq!(fs::read(&target_path).unwrap(), mmdb_bytes);
        validate_mmdb_file(&target_path).unwrap();

        // Gzipped install replacing existing target
        let gz_bytes = gzip_compress(&mmdb_bytes);
        let mut gz_cursor = std::io::Cursor::new(&gz_bytes);
        install_stream_to_db(&mut gz_cursor, dir.path(), target_filename, "test://gz").unwrap();
        assert_only_database(dir.path(), target_filename);
        assert_eq!(fs::read(&target_path).unwrap(), mmdb_bytes);
        validate_mmdb_file(&target_path).unwrap();
    }

    #[test]
    fn geo_update_keeps_old_mmap_readable_after_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(CITY_FILENAME);
        let old = build_minimal_valid_mmdb("Seattle");
        let new = build_minimal_valid_mmdb("New York");
        let lookup_city = |provider: &LocalDbProvider| {
            provider
                .lookup("8.8.8.8".parse().unwrap())
                .unwrap()
                .unwrap()
                .city
                .unwrap()
        };
        install_stream_to_db(&mut old.as_slice(), dir.path(), CITY_FILENAME, "test://old").unwrap();
        let old_load = LocalDbProvider::load(dir.path());
        assert!(old_load.warnings.is_empty());
        assert_eq!(lookup_city(&old_load.provider), "Seattle");

        let gzip = gzip_compress(&new);
        install_stream_to_db(
            &mut gzip.as_slice(),
            dir.path(),
            CITY_FILENAME,
            "test://new",
        )
        .unwrap();
        assert_eq!(lookup_city(&old_load.provider), "Seattle");
        assert_eq!(fs::read(&target).unwrap(), new);
        let new_load = LocalDbProvider::load(dir.path());
        assert!(new_load.warnings.is_empty());
        assert_eq!(lookup_city(&new_load.provider), "New York");
        assert_only_database(dir.path(), CITY_FILENAME);
    }

    #[test]
    fn geo_concurrent_install_owns_its_staging_file() {
        struct ReadFn<F>(F);
        impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for ReadFn<F> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                (self.0)(buffer)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let directory = dir.path();
        let first = build_minimal_valid_mmdb("Seattle");
        let second = build_minimal_valid_mmdb("New York");

        // The first installer fails after the second has published successfully.
        // Its cleanup must leave the published database intact.
        let mut reader = first.as_slice();
        let mut paused = false;
        let overlapping_reader = |buffer: &mut [u8]| {
            if paused {
                return Err(io::Error::other("interrupted first download"));
            }
            paused = true;
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        install_stream_to_db(
                            &mut second.as_slice(),
                            directory,
                            CITY_FILENAME,
                            "test://second",
                        )
                        .unwrap();
                    })
                    .join()
                    .unwrap();
            });
            assert_eq!(fs::read_dir(directory).unwrap().count(), 2);
            reader.read(buffer)
        };
        let error = install_stream_to_db(
            &mut ReadFn(overlapping_reader),
            directory,
            CITY_FILENAME,
            "test://first",
        )
        .unwrap_err();
        assert!(error.contains("interrupted first download"));
        assert_eq!(fs::read(directory.join(CITY_FILENAME)).unwrap(), second);
        assert_only_database(directory, CITY_FILENAME);
    }

    #[test]
    fn geo_concurrent_update_is_rejected_at_entry() {
        let _test_guard = GEO_UPDATE_TEST_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let running_update = UPDATE_LOCK.lock().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            let directory = dir.path();
            scope.spawn(move || {
                let result = update_geo_databases(directory);
                sender.send(result).unwrap();
            });
            let result = receiver.recv_timeout(Duration::from_secs(5));
            drop(running_update);
            result
        });
        let error = result
            .expect("concurrent update must return while the lock is held")
            .unwrap_err();
        assert_eq!(error, "Geo database update already in progress");
        assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn geo_directory_sync_failure_keeps_successful_publication() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(CITY_FILENAME);
        let bytes = build_minimal_valid_mmdb("Seattle");
        let (temp, mut file) = TempFile::create(dir.path(), CITY_FILENAME).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        drop(file);

        temp.publish(&target, || {
            assert_eq!(fs::read(&target).unwrap(), bytes);
            Err(io::Error::other("simulated directory sync failure"))
        })
        .unwrap();
        validate_mmdb_file(&target).unwrap();
        assert_only_database(dir.path(), CITY_FILENAME);
    }
}
