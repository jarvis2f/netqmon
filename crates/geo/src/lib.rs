//! `GeoIP` and ASN enrichment abstractions for netqmon.
//!
//! Databases are always loaded using read-only `mmap`. The provider skips and
//! reports a warning for each database it cannot map, including on filesystems
//! that do not support mapping. The Controller publishes databases in
//! `/data/geo` by renaming fresh temporary files over the destination. Callers
//! must keep mapped files, including symlink targets, immutable and use atomic
//! replacement for updates.

use std::error::Error;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Mmap, Reader, geoip2};
use serde::Deserialize;

/// Default directory mounted by the Controller container for local databases.
pub const DEFAULT_GEO_DIRECTORY: &str = "/data/geo";

mod mapped {
    #![allow(unsafe_code)]

    use std::fs::{self, File};
    use std::io;
    use std::path::Path;

    use maxminddb::{MaxMindDbError, Mmap, Reader};

    pub(super) fn open_mapped_reader(path: &Path) -> Result<Reader<Mmap>, MaxMindDbError> {
        if !fs::metadata(path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Geo database path must refer to a regular file",
            )
            .into());
        }

        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Geo database must be a non-empty regular file",
            )
            .into());
        }
        // SAFETY: The read-only mapping uses the same file descriptor checked
        // above. The Controller publishes databases by renaming fresh temporary
        // files with all writers closed. Mapped files must remain immutable for
        // the lifetime of the reader, including when callers use other paths.
        let mmap = unsafe { Mmap::map(&file) }.map_err(MaxMindDbError::Mmap)?;
        Reader::from_source(mmap)
    }
}

/// Destination intelligence returned by a [`GeoProvider`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GeoRecord {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
}

impl GeoRecord {
    /// Returns true when the lookup did not yield any enrichment field.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Metadata information about a local MMDB database file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoDatabaseMetadata {
    pub filename: String,
    pub path: String,
    pub installed: bool,
    pub database_type: Option<String>,
    pub build_epoch: Option<u64>,
    pub file_size_bytes: u64,
    pub last_modified_unix_s: Option<u64>,
    pub record_count: Option<u32>,
}

/// Inspects a single mmdb file if it exists and extracts metadata.
///
/// See the [crate-level file requirements](crate) for managed paths.
#[must_use]
pub fn inspect_database(path: &Path) -> Option<GeoDatabaseMetadata> {
    let metadata = fs::metadata(path).ok()?;
    let filename = path.file_name()?.to_string_lossy().into_owned();
    let file_size_bytes = metadata.len();
    let last_modified_unix_s = metadata
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    let (database_type, build_epoch, record_count) = match mapped::open_mapped_reader(path) {
        Ok(reader) => {
            let meta = reader.metadata();
            (
                Some(meta.database_type.clone()),
                Some(meta.build_epoch),
                Some(meta.node_count),
            )
        }
        Err(_) => (None, None, None),
    };

    Some(GeoDatabaseMetadata {
        filename,
        path: path.to_string_lossy().into_owned(),
        installed: true,
        database_type,
        build_epoch,
        file_size_bytes,
        last_modified_unix_s,
        record_count,
    })
}

/// Validates that raw bytes represent a readable MMDB database.
///
/// # Errors
///
/// Returns [`GeoError`] when the byte slice cannot be parsed as an MMDB reader.
pub fn validate_mmdb_bytes(bytes: &[u8]) -> Result<(), GeoError> {
    Reader::from_source(bytes).map(|_| ()).map_err(geo_error)
}

/// Validates that the file at `path` is a readable MMDB database.
///
/// Uses the [crate-level file requirements](crate) for read-only mapping.
///
/// # Errors
///
/// Returns [`GeoError`] when the file cannot be opened, is not a non-empty regular
/// file, or cannot be mapped and parsed as an MMDB reader.
pub fn validate_mmdb_file(path: &Path) -> Result<(), GeoError> {
    mapped::open_mapped_reader(path)
        .map(|_| ())
        .map_err(geo_error)
}

/// A recoverable `GeoIP` lookup failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoError(String);

impl GeoError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for GeoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for GeoError {}

/// Provides optional local destination intelligence without network access.
pub trait GeoProvider: Send + Sync {
    /// Looks up an IPv4 or IPv6 address using default English or fallback locale.
    ///
    /// `Ok(None)` means that the provider is disabled or has no record for the
    /// address. Callers should preserve traffic data in that case.
    ///
    /// # Errors
    ///
    /// Returns an error when an enabled provider cannot read or decode its
    /// local data source for this address.
    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        self.lookup_with_lang(ip, None)
    }

    /// Looks up an IPv4 or IPv6 address with an optional requested language tag (e.g. `zh-CN`, `en`).
    ///
    /// # Errors
    ///
    /// Returns an error when an enabled provider cannot read or decode its
    /// local data source for this address.
    fn lookup_with_lang(
        &self,
        ip: IpAddr,
        _lang: Option<&str>,
    ) -> Result<Option<GeoRecord>, GeoError> {
        self.lookup(ip)
    }

    /// Looks up only the autonomous system number (ASN) for an IP address.
    ///
    /// Implementations with separate City/Country and ASN databases should
    /// override this to avoid decoding city/country metadata and faulting
    /// larger MMDB files on high-frequency classification hot paths.
    ///
    /// # Errors
    ///
    /// Returns an error when an enabled provider cannot read or decode its
    /// local ASN data source for this address.
    fn lookup_asn(&self, ip: IpAddr) -> Result<Option<u32>, GeoError> {
        Ok(self.lookup(ip)?.and_then(|record| record.asn))
    }

    /// Reports whether at least one backing data source is available.
    fn is_enabled(&self) -> bool;
}

/// Provider used when no local Geo database is installed.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledGeoProvider;

impl GeoProvider for DisabledGeoProvider {
    fn lookup(&self, _ip: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        Ok(None)
    }

    fn lookup_with_lang(
        &self,
        _ip: IpAddr,
        _lang: Option<&str>,
    ) -> Result<Option<GeoRecord>, GeoError> {
        Ok(None)
    }

    fn lookup_asn(&self, _ip: IpAddr) -> Result<Option<u32>, GeoError> {
        Ok(None)
    }

    fn is_enabled(&self) -> bool {
        false
    }
}

#[derive(Debug)]
enum DatabaseReader {
    City(Reader<Mmap>),
    Country(Reader<Mmap>),
    Asn(Reader<Mmap>),
}

impl DatabaseReader {
    fn merge_into(
        &self,
        target: &mut GeoRecord,
        ip: IpAddr,
        lang: Option<&str>,
    ) -> Result<(), GeoError> {
        match self {
            Self::City(reader) => merge_city(target, reader, ip, lang),
            Self::Country(reader) => merge_country(target, reader, ip, lang),
            Self::Asn(reader) => merge_asn(target, reader, ip),
        }
    }
}

/// A local provider assembled from supported `*.mmdb` files in one directory.
#[derive(Debug, Default)]
pub struct LocalDbProvider {
    databases: Vec<DatabaseReader>,
}

/// Outcome of scanning a directory for local Geo databases.
#[derive(Debug, Default)]
pub struct LocalDbLoad {
    pub provider: LocalDbProvider,
    pub warnings: Vec<String>,
}

impl LocalDbProvider {
    /// Loads every supported `MaxMind` DB file in `directory`.
    ///
    /// A missing directory, an empty directory, corrupt files, and unsupported
    /// database types all leave the provider usable. Problems are returned as
    /// warnings so Controller startup is never blocked by optional enrichment.
    /// See the [crate-level file requirements](crate) for managed paths.
    #[must_use]
    pub fn load(directory: &Path) -> LocalDbLoad {
        let mut load = LocalDbLoad::default();
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return load,
            Err(error) => {
                load.warnings.push(format!(
                    "cannot read Geo database directory {}: {error}",
                    directory.display()
                ));
                return load;
            }
        };
        let mut paths = entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("mmdb"))
            })
            .collect::<Vec<_>>();
        paths.sort();
        for path in paths {
            load.provider.add_database(&path, &mut load.warnings);
        }
        load
    }

    fn add_database(&mut self, path: &Path, warnings: &mut Vec<String>) {
        let reader = match mapped::open_mapped_reader(path) {
            Ok(reader) => reader,
            Err(error) => {
                warnings.push(format!(
                    "cannot load Geo database {}: {error}",
                    path.display()
                ));
                return;
            }
        };
        let database_type = reader.metadata().database_type.as_str();
        let database_type_lower = database_type.to_ascii_lowercase();
        let database = if database_type_lower.contains("city") {
            DatabaseReader::City(reader)
        } else if database_type_lower.contains("country") {
            DatabaseReader::Country(reader)
        } else if database_type_lower.contains("asn") {
            DatabaseReader::Asn(reader)
        } else {
            warnings.push(format!(
                "unsupported Geo database type {database_type} in {}",
                path.display()
            ));
            return;
        };
        self.databases.push(database);
    }
}

#[derive(Debug, Deserialize)]
struct FlatCountry<'a> {
    country_code: Option<&'a str>,
    country_name: Option<&'a str>,
}

impl GeoProvider for LocalDbProvider {
    fn lookup(&self, ip: IpAddr) -> Result<Option<GeoRecord>, GeoError> {
        self.lookup_with_lang(ip, None)
    }

    fn lookup_with_lang(
        &self,
        ip: IpAddr,
        lang: Option<&str>,
    ) -> Result<Option<GeoRecord>, GeoError> {
        let mut record = GeoRecord::default();
        for database in &self.databases {
            database.merge_into(&mut record, ip, lang)?;
        }
        Ok((!record.is_empty()).then_some(record))
    }

    fn lookup_asn(&self, ip: IpAddr) -> Result<Option<u32>, GeoError> {
        for database in &self.databases {
            if let DatabaseReader::Asn(reader) = database {
                let lookup = reader.lookup(ip).map_err(geo_error)?;
                if let Some(asn) = lookup.decode::<geoip2::Asn<'_>>().map_err(geo_error)?
                    && let Some(number) = asn.autonomous_system_number
                {
                    return Ok(Some(number));
                }
            }
        }
        Ok(None)
    }

    fn is_enabled(&self) -> bool {
        !self.databases.is_empty()
    }
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Resolves localized string from `MaxMind` `Names` based on language preference.
#[must_use]
pub fn resolve_names<'a>(names: &'a geoip2::Names<'a>, lang: Option<&str>) -> Option<&'a str> {
    if let Some(l) = lang {
        if starts_with_ignore_ascii_case(l, "zh") {
            if let Some(name) = names.simplified_chinese {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "de") {
            if let Some(name) = names.german {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "es") {
            if let Some(name) = names.spanish {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "fr") {
            if let Some(name) = names.french {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "ja") {
            if let Some(name) = names.japanese {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "pt") {
            if let Some(name) = names.brazilian_portuguese {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "ru") {
            if let Some(name) = names.russian {
                return Some(name);
            }
        } else if starts_with_ignore_ascii_case(l, "en")
            && let Some(name) = names.english
        {
            return Some(name);
        }
    }
    names
        .english
        .or(names.simplified_chinese)
        .or(names.german)
        .or(names.spanish)
        .or(names.french)
        .or(names.japanese)
        .or(names.brazilian_portuguese)
        .or(names.russian)
}

fn merge_city(
    target: &mut GeoRecord,
    reader: &Reader<impl AsRef<[u8]>>,
    ip: IpAddr,
    lang: Option<&str>,
) -> Result<(), GeoError> {
    let lookup = reader.lookup(ip).map_err(geo_error)?;
    let Some(city) = lookup.decode::<geoip2::City<'_>>().map_err(geo_error)? else {
        return Ok(());
    };
    fill_country(
        target,
        city.country.iso_code,
        resolve_names(&city.country.names, lang),
    );
    target.region = target.region.take().or_else(|| {
        city.subdivisions
            .first()
            .and_then(|region| resolve_names(&region.names, lang).or(region.iso_code))
            .map(str::to_owned)
    });
    target.city = target
        .city
        .take()
        .or_else(|| resolve_names(&city.city.names, lang).map(str::to_owned));
    target.latitude = target.latitude.or(city.location.latitude);
    target.longitude = target.longitude.or(city.location.longitude);
    Ok(())
}

fn merge_country(
    target: &mut GeoRecord,
    reader: &Reader<impl AsRef<[u8]>>,
    ip: IpAddr,
    lang: Option<&str>,
) -> Result<(), GeoError> {
    let lookup = reader.lookup(ip).map_err(geo_error)?;
    if let Ok(Some(flat)) = lookup.decode::<FlatCountry<'_>>() {
        if flat.country_code.is_some() || flat.country_name.is_some() {
            fill_country(target, flat.country_code, flat.country_name);
            return Ok(());
        }
    }
    let Some(country) = lookup.decode::<geoip2::Country<'_>>().map_err(geo_error)? else {
        return Ok(());
    };
    fill_country(
        target,
        country.country.iso_code,
        resolve_names(&country.country.names, lang),
    );
    Ok(())
}

fn merge_asn(
    target: &mut GeoRecord,
    reader: &Reader<impl AsRef<[u8]>>,
    ip: IpAddr,
) -> Result<(), GeoError> {
    let lookup = reader.lookup(ip).map_err(geo_error)?;
    let Some(asn) = lookup.decode::<geoip2::Asn<'_>>().map_err(geo_error)? else {
        return Ok(());
    };
    target.asn = target.asn.or(asn.autonomous_system_number);
    target.organization = target.organization.take().or_else(|| {
        asn.autonomous_system_organization
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    });
    Ok(())
}

fn fill_country(target: &mut GeoRecord, code: Option<&str>, name: Option<&str>) {
    target.country_code = target
        .country_code
        .take()
        .or_else(|| code.map(str::to_owned));
    target.country_name = target
        .country_name
        .take()
        .or_else(|| name.map(str::to_owned));
}

fn geo_error(error: impl fmt::Display) -> GeoError {
    GeoError::new(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{
        DisabledGeoProvider, GeoProvider, GeoRecord, LocalDbProvider, inspect_database, mapped,
        validate_mmdb_file,
    };

    fn push_mmdb_str(buf: &mut Vec<u8>, value: &str) {
        let len = value.len();
        if len < 29 {
            buf.push(0x40 | u8::try_from(len).unwrap());
        } else {
            assert!(len < 29 + 256);
            buf.push(0x40 | 0x1d);
            buf.push(u8::try_from(len - 29).unwrap());
        }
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

    fn build_minimal_mmdb(database_type: &str, data_section: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        // 1 node, 24-bit records: both 0 and 1 branches point to data offset 0 (node_count + 16 = 17).
        buf.extend_from_slice(&[0x00, 0x00, 0x11, 0x00, 0x00, 0x11]);
        // 16-byte data section separator.
        buf.extend_from_slice(&[0u8; 16]);
        buf.extend_from_slice(data_section);
        // Metadata marker and map.
        buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        push_mmdb_map_header(&mut buf, 9);
        push_mmdb_str(&mut buf, "binary_format_major_version");
        push_mmdb_uint16(&mut buf, 2);
        push_mmdb_str(&mut buf, "binary_format_minor_version");
        push_mmdb_uint16(&mut buf, 0);
        push_mmdb_str(&mut buf, "build_epoch");
        push_mmdb_uint64(&mut buf, 1_700_000_000);
        push_mmdb_str(&mut buf, "database_type");
        push_mmdb_str(&mut buf, database_type);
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

    fn build_city_mmdb(iso_code: &str, country_en: &str, city_en: &str) -> Vec<u8> {
        let mut data = Vec::new();
        push_mmdb_map_header(&mut data, 2);
        push_mmdb_str(&mut data, "city");
        push_mmdb_map_header(&mut data, 1);
        push_mmdb_str(&mut data, "names");
        push_mmdb_map_header(&mut data, 1);
        push_mmdb_str(&mut data, "en");
        push_mmdb_str(&mut data, city_en);
        push_mmdb_str(&mut data, "country");
        push_mmdb_map_header(&mut data, 2);
        push_mmdb_str(&mut data, "iso_code");
        push_mmdb_str(&mut data, iso_code);
        push_mmdb_str(&mut data, "names");
        push_mmdb_map_header(&mut data, 1);
        push_mmdb_str(&mut data, "en");
        push_mmdb_str(&mut data, country_en);
        build_minimal_mmdb("GeoLite2-City", &data)
    }

    fn build_asn_mmdb(asn: u32, org: &str) -> Vec<u8> {
        let mut data = Vec::new();
        push_mmdb_map_header(&mut data, 2);
        push_mmdb_str(&mut data, "autonomous_system_number");
        push_mmdb_uint32(&mut data, asn);
        push_mmdb_str(&mut data, "autonomous_system_organization");
        push_mmdb_str(&mut data, org);
        build_minimal_mmdb("GeoLite2-ASN", &data)
    }

    #[test]
    fn disabled_provider_is_an_explicit_non_error_state() {
        let provider = DisabledGeoProvider;
        assert!(!provider.is_enabled());
        assert_eq!(
            provider.lookup("2001:db8::1".parse().unwrap()).unwrap(),
            None
        );
    }

    #[test]
    fn empty_records_are_detectable() {
        assert!(GeoRecord::default().is_empty());
        assert!(
            !GeoRecord {
                country_code: Some("US".to_owned()),
                ..GeoRecord::default()
            }
            .is_empty()
        );
    }

    #[test]
    fn missing_directory_disables_enrichment_without_an_error() {
        let directory = tempfile::tempdir().unwrap();
        let load = LocalDbProvider::load(&directory.path().join("missing"));
        assert!(!load.provider.is_enabled());
        assert!(load.warnings.is_empty());
    }

    #[test]
    fn empty_database_file_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let empty_path = directory.path().join("empty.mmdb");
        fs::write(&empty_path, b"").unwrap();

        let error = mapped::open_mapped_reader(&empty_path).unwrap_err();
        assert!(error.to_string().contains("non-empty regular file"));

        let inspected = inspect_database(&empty_path).unwrap();
        assert_eq!(inspected.file_size_bytes, 0);
        assert_eq!(inspected.database_type, None);

        let load = LocalDbProvider::load(directory.path());
        assert!(!load.provider.is_enabled());
        assert_eq!(load.warnings.len(), 1);
        assert!(load.warnings[0].contains("empty.mmdb"));
    }

    #[test]
    fn non_regular_paths_fail_without_panicking() {
        let directory = tempfile::tempdir().unwrap();
        let dir_err = validate_mmdb_file(directory.path()).unwrap_err();
        assert!(dir_err.to_string().contains("regular file"));

        let dev_null = Path::new("/dev/null");
        if dev_null.exists() {
            let dev_err = validate_mmdb_file(dev_null).unwrap_err();
            assert!(dev_err.to_string().contains("regular file"));
        }
    }

    #[test]
    fn corrupt_databases_are_skipped_with_a_warning() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("broken.mmdb"), b"not an mmdb").unwrap();
        let load = LocalDbProvider::load(directory.path());
        assert!(!load.provider.is_enabled());
        assert_eq!(load.warnings.len(), 1);
        assert!(load.warnings[0].contains("broken.mmdb"));
    }

    #[test]
    fn mapped_databases_expose_metadata_and_enrich_lookups() {
        let directory = tempfile::tempdir().unwrap();
        let city_path = directory.path().join("GeoLite2-City.mmdb");
        let asn_path = directory.path().join("GeoLite2-ASN.mmdb");
        fs::write(
            &city_path,
            build_city_mmdb("US", "United States", "Mountain View"),
        )
        .unwrap();
        fs::write(&asn_path, build_asn_mmdb(15169, "GOOGLE")).unwrap();

        let inspected = inspect_database(&city_path).unwrap();
        assert_eq!(inspected.database_type.as_deref(), Some("GeoLite2-City"));
        assert_eq!(inspected.build_epoch, Some(1_700_000_000));
        assert_eq!(inspected.record_count, Some(1));

        let mapped_load = LocalDbProvider::load(directory.path());
        assert!(mapped_load.warnings.is_empty());
        assert!(mapped_load.provider.is_enabled());
        let mapped_record = mapped_load
            .provider
            .lookup("8.8.8.8".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(mapped_record.country_code.as_deref(), Some("US"));
        assert_eq!(mapped_record.country_name.as_deref(), Some("United States"));
        assert_eq!(mapped_record.city.as_deref(), Some("Mountain View"));
        assert_eq!(mapped_record.asn, Some(15169));
        assert_eq!(mapped_record.organization.as_deref(), Some("GOOGLE"));
    }

    #[test]
    fn validate_mmdb_file_accepts_valid_and_rejects_empty_or_corrupt_files() {
        let directory = tempfile::tempdir().unwrap();
        let valid_path = directory.path().join("valid.mmdb");
        let empty_path = directory.path().join("empty.mmdb");
        let corrupt_path = directory.path().join("corrupt.mmdb");
        let missing_path = directory.path().join("missing.mmdb");

        fs::write(
            &valid_path,
            build_city_mmdb("US", "United States", "Mountain View"),
        )
        .unwrap();
        fs::write(&empty_path, b"").unwrap();
        fs::write(&corrupt_path, b"not an mmdb").unwrap();

        validate_mmdb_file(&valid_path).unwrap();
        assert!(validate_mmdb_file(&empty_path).is_err());
        assert!(validate_mmdb_file(&corrupt_path).is_err());
        assert!(validate_mmdb_file(&missing_path).is_err());
    }

    #[test]
    fn resolve_names_prefers_requested_language_with_fallback() {
        use maxminddb::geoip2::Names;

        let names = Names {
            english: Some("United States"),
            simplified_chinese: Some("美国"),
            german: Some("Vereinigte Staaten"),
            spanish: Some("Estados Unidos"),
            french: Some("États-Unis"),
            japanese: Some("アメリカ合衆国"),
            brazilian_portuguese: Some("Estados Unidos"),
            russian: Some("США"),
        };

        assert_eq!(super::resolve_names(&names, Some("zh-CN")), Some("美国"));
        assert_eq!(super::resolve_names(&names, Some("zh")), Some("美国"));
        assert_eq!(super::resolve_names(&names, Some("ZH-CN")), Some("美国"));

        assert_eq!(
            super::resolve_names(&names, Some("en")),
            Some("United States")
        );
        assert_eq!(
            super::resolve_names(&names, Some("en-US")),
            Some("United States")
        );
        assert_eq!(
            super::resolve_names(&names, Some("de")),
            Some("Vereinigte Staaten")
        );
        assert_eq!(
            super::resolve_names(&names, Some("ja")),
            Some("アメリカ合衆国")
        );

        assert_eq!(
            super::resolve_names(&names, Some("ko")),
            Some("United States")
        );
        assert_eq!(super::resolve_names(&names, None), Some("United States"));

        let names_no_en = Names {
            english: None,
            simplified_chinese: Some("中国"),
            ..Names::default()
        };
        assert_eq!(super::resolve_names(&names_no_en, Some("en")), Some("中国"));
        assert_eq!(super::resolve_names(&names_no_en, None), Some("中国"));
    }

    #[test]
    fn local_db_provider_loads_country_and_asn_with_ipvall_types() {
        let dir = Path::new("../../target/geo");
        let city_path = if dir.join("GeoLite2-City.mmdb").exists() {
            Some(dir.join("GeoLite2-City.mmdb"))
        } else if dir.join("Geo-Country.mmdb").exists() {
            Some(dir.join("Geo-Country.mmdb"))
        } else {
            None
        };
        let asn_path = if dir.join("GeoLite2-ASN.mmdb").exists() {
            Some(dir.join("GeoLite2-ASN.mmdb"))
        } else if dir.join("Geo-ASN.mmdb").exists() {
            Some(dir.join("Geo-ASN.mmdb"))
        } else {
            None
        };

        if let (Some(city_path), Some(asn_path)) = (city_path, asn_path) {
            assert!(mapped::open_mapped_reader(&city_path).is_ok());
            assert!(mapped::open_mapped_reader(&asn_path).is_ok());

            let inspected = inspect_database(&city_path).unwrap();
            assert!(inspected.database_type.is_some());
            assert!(inspected.record_count.is_some());

            let load = LocalDbProvider::load(dir);
            assert!(
                load.warnings.is_empty(),
                "unexpected warnings: {:?}",
                load.warnings
            );
            assert!(load.provider.is_enabled());

            let record_8888 = load
                .provider
                .lookup("8.8.8.8".parse().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(record_8888.country_code.as_deref(), Some("US"));
            assert_eq!(record_8888.asn, Some(15169));

            let record_cn = load
                .provider
                .lookup_with_lang("223.5.5.5".parse().unwrap(), Some("zh-CN"))
                .unwrap()
                .unwrap();
            assert_eq!(record_cn.country_code.as_deref(), Some("CN"));
            assert!(record_cn.asn.is_some());
        }
    }
}
