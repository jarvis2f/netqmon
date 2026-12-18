//! Stage one boundary-aligned batch of traffic facts as an immutable Parquet part.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use arrow_array::{Array, ArrayRef, Int32Array, Int64Array, RecordBatch, UInt8Array, UInt64Array};
use netqmon_protocol::v1::{Direction, FlowScope};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use parquet::schema::types::ColumnPath;

use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId, TrafficFact,
};
use crate::manifest::{PartDictRefs, PartEntry, fingerprint, lock_exclusive};

const ROW_GROUP_ROWS: usize = 65_536;
const BATCH_ROWS: usize = 8_192;

/// Reuse immutable Parquet properties across every part and disable dictionary
/// encoding for high-cardinality columns. Their per-row-group `Interner`/dictionary
/// tables dominate short-lived allocations and rarely reduce Zstd output.
fn traffic_writer_properties() -> WriterProperties {
    static PROPERTIES: OnceLock<WriterProperties> = OnceLock::new();
    PROPERTIES
        .get_or_init(|| {
            let mut builder = WriterProperties::builder()
                .set_compression(Compression::ZSTD(
                    ZstdLevel::try_new(1).expect("static zstd level is valid"),
                ))
                .set_max_row_group_row_count(Some(ROW_GROUP_ROWS));
            for column in [
                "domain_id",
                "remote_ip_id",
                "upload_bytes",
                "download_bytes",
                "packets",
                "flow_count",
            ] {
                builder = builder.set_column_dictionary_enabled(ColumnPath::from(column), false);
            }
            builder.build()
        })
        .clone()
}

/// Write one nonempty batch. The caller chooses the time boundary, row order and part size.
/// Reuse the same sequence and ordered facts on replay. The final name is immutable.
pub(crate) fn seal(dir: &Path, seq: u64, facts: &[TrafficFact]) -> io::Result<PartEntry> {
    let mut starts = facts.iter().map(|fact| fact.bucket_start_ms);
    let first = starts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty Parquet part"))?;
    let (min_bucket_ms, max_bucket_ms) = starts.fold((first, first), |(min, max), start| {
        (min.min(start), max.max(start))
    });
    let row_count = facts.len() as u64;
    let filename = PartEntry::filename(min_bucket_ms, max_bucket_ms, seq);
    let path = dir.join(&filename);
    let temp_path = dir.join(format!("{filename}.tmp"));
    let _lock = lock_exclusive(dir)?;
    let directory = File::open(dir)?;

    let mut file = File::create(&temp_path)?;
    let mut batches = facts.chunks(BATCH_ROWS).map(fact_batch);
    let first_batch = batches.next().unwrap()?;
    let schema = first_batch.schema();
    let props = traffic_writer_properties();
    let mut writer = ArrowWriter::try_new(&mut file, Arc::clone(&schema), Some(props))
        .map_err(io::Error::other)?;
    writer.write(&first_batch).map_err(io::Error::other)?;
    drop(first_batch);
    for batch in batches {
        writer.write(&batch?).map_err(io::Error::other)?;
    }
    writer.close().map_err(io::Error::other)?;

    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&temp_path)?)
        .map_err(io::Error::other)?;
    let footer_rows = reader.metadata().file_metadata().num_rows();
    if u64::try_from(footer_rows) != Ok(row_count) || *reader.schema() != schema {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged Parquet footer disagrees with the input schema or row count",
        ));
    }
    let (size_bytes, sha256) = fingerprint(&temp_path)?;
    crate::sync_all(&file)?;
    match fingerprint(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(&temp_path, path)?,
        Ok((existing_size, existing_sha))
            if existing_size == size_bytes && existing_sha == sha256 =>
        {
            fs::remove_file(&temp_path)?;
        }
        Ok(_) => {
            fs::remove_file(&temp_path)?;
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("sealed part differs from replay: {filename}"),
            ));
        }
        Err(error) => return Err(error),
    }
    let dict_refs = compute_dict_refs(facts);
    crate::sync_all(&directory)?;
    if let Ok(file) = File::open(dir.join(&filename)) {
        crate::page_cache::dontneed(&file);
    }
    Ok(PartEntry {
        filename,
        row_count,
        min_bucket_ms,
        max_bucket_ms,
        size_bytes,
        sha256,
        dict_refs: Some(dict_refs),
    })
}

pub(crate) fn compute_dict_refs(facts: &[TrafficFact]) -> PartDictRefs {
    let mut domain_ids = Vec::with_capacity(facts.len().min(4_096));
    let mut remote_ip_ids = Vec::with_capacity(facts.len().min(4_096));
    for fact in facts {
        domain_ids.push(fact.domain_id.0);
        remote_ip_ids.push(fact.remote_ip_id.0);
    }
    domain_ids.sort_unstable();
    domain_ids.dedup();
    remote_ip_ids.sort_unstable();
    remote_ip_ids.dedup();
    PartDictRefs {
        domain_ids,
        remote_ip_ids,
    }
}

pub(crate) fn fact_batch(facts: &[TrafficFact]) -> io::Result<RecordBatch> {
    macro_rules! column {
        ($name:ident, $array:ident, |$fact:ident| $value:expr) => {
            (
                stringify!($name),
                Arc::new($array::from_iter_values(facts.iter().map(|$fact| $value))) as ArrayRef,
            )
        };
    }
    RecordBatch::try_from_iter([
        column!(gateway_id, UInt64Array, |fact| fact.gateway_id.0),
        column!(scope, UInt8Array, |fact| {
            u8::try_from(fact.scope as i32).expect("FlowScope fits in u8")
        }),
        column!(direction, UInt8Array, |fact| {
            u8::try_from(fact.direction as i32).expect("Direction fits in u8")
        }),
        column!(protocol, UInt8Array, |fact| fact.protocol),
        column!(ip_version, UInt8Array, |fact| fact.ip_version as u8),
        column!(device_id, UInt64Array, |fact| fact.device_id.0),
        column!(application_id, UInt64Array, |fact| fact.application_id.0),
        column!(category_id, UInt64Array, |fact| fact.category_id.0),
        column!(organization_id, UInt64Array, |fact| fact.organization_id.0),
        column!(protocol_id, UInt64Array, |fact| fact.protocol_id.0),
        column!(domain_id, UInt64Array, |fact| fact.domain_id.0),
        column!(remote_ip_id, UInt64Array, |fact| fact.remote_ip_id.0),
        column!(upload_bytes, UInt64Array, |fact| fact.upload_bytes),
        column!(download_bytes, UInt64Array, |fact| fact.download_bytes),
        column!(packets, UInt64Array, |fact| fact.packets),
        column!(flow_count, UInt64Array, |fact| fact.flow_count),
        column!(bucket_start_ms, Int64Array, |fact| fact.bucket_start_ms),
        column!(bucket_ms, Int32Array, |fact| fact.bucket_ms),
    ])
    .map_err(io::Error::other)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn read_part(dir: &Path, part: &PartEntry) -> io::Result<Vec<TrafficFact>> {
    let mut facts = Vec::new();
    read_part_into(dir, part, &mut facts)?;
    Ok(facts)
}

pub(crate) fn read_part_into(
    dir: &Path,
    part: &PartEntry,
    facts: &mut Vec<TrafficFact>,
) -> io::Result<()> {
    let path = dir.join(&part.filename);
    let file_bytes = File::open(&path)?.metadata()?.len();
    let builder =
        ParquetRecordBatchReaderBuilder::try_new(File::open(&path)?).map_err(io::Error::other)?;
    let footer_rows = u64::try_from(builder.metadata().file_metadata().num_rows()).ok();
    if footer_rows != Some(part.row_count) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parquet rows disagree with the manifest",
        ));
    }
    let reader = builder.build().map_err(io::Error::other)?;
    let initial_cap = usize::try_from(part.row_count).unwrap_or(0).min(65_536);
    let start = facts.len();
    facts.reserve(initial_cap);
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        decode_batch_facts(&batch, facts)?;
    }
    let decoded = &facts[start..];
    if u64::try_from(decoded.len()) != Ok(part.row_count)
        || decoded.iter().map(|fact| fact.bucket_start_ms).min() != Some(part.min_bucket_ms)
        || decoded.iter().map(|fact| fact.bucket_start_ms).max() != Some(part.max_bucket_ms)
    {
        facts.truncate(start);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parquet rows disagree with the manifest",
        ));
    }
    if let Some(expected) = &part.dict_refs
        && compute_dict_refs(decoded) != *expected
    {
        facts.truncate(start);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parquet dict_refs disagree with the manifest",
        ));
    }
    crate::page_cache::completed_read(&path, file_bytes);
    Ok(())
}

fn decode_batch_facts(batch: &RecordBatch, out: &mut Vec<TrafficFact>) -> io::Result<()> {
    macro_rules! col {
        ($name:ident, $array:ident) => {
            batch
                .column_by_name(stringify!($name))
                .and_then(|column| column.as_any().downcast_ref::<$array>())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        concat!("invalid Parquet column: ", stringify!($name)),
                    )
                })?
        };
    }
    macro_rules! val {
        ($col:ident, $name:ident, $row:expr) => {{
            if $col.is_null($row) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    concat!("invalid Parquet column: ", stringify!($name)),
                ));
            }
            $col.value($row)
        }};
    }
    let gateway_id = col!(gateway_id, UInt64Array);
    let scope = col!(scope, UInt8Array);
    let direction = col!(direction, UInt8Array);
    let protocol = col!(protocol, UInt8Array);
    let ip_version = col!(ip_version, UInt8Array);
    let device_id = col!(device_id, UInt64Array);
    let application_id = col!(application_id, UInt64Array);
    let category_id = col!(category_id, UInt64Array);
    let organization_id = col!(organization_id, UInt64Array);
    let protocol_id = col!(protocol_id, UInt64Array);
    let domain_id = col!(domain_id, UInt64Array);
    let remote_ip_id = col!(remote_ip_id, UInt64Array);
    let upload_bytes = col!(upload_bytes, UInt64Array);
    let download_bytes = col!(download_bytes, UInt64Array);
    let packets = col!(packets, UInt64Array);
    let flow_count = col!(flow_count, UInt64Array);
    let bucket_start_ms = col!(bucket_start_ms, Int64Array);
    let bucket_ms = col!(bucket_ms, Int32Array);

    let invalid_enum = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    out.reserve(batch.num_rows());
    for row in 0..batch.num_rows() {
        out.push(TrafficFact {
            gateway_id: GatewayId(val!(gateway_id, gateway_id, row)),
            scope: FlowScope::try_from(i32::from(val!(scope, scope, row))).map_err(invalid_enum)?,
            direction: Direction::try_from(i32::from(val!(direction, direction, row)))
                .map_err(invalid_enum)?,
            protocol: val!(protocol, protocol, row),
            ip_version: match val!(ip_version, ip_version, row) {
                4 => IpVersion::V4,
                6 => IpVersion::V6,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid IP version",
                    ));
                }
            },
            device_id: DeviceId(val!(device_id, device_id, row)),
            application_id: ApplicationId(val!(application_id, application_id, row)),
            category_id: CategoryId(val!(category_id, category_id, row)),
            organization_id: OrganizationId(val!(organization_id, organization_id, row)),
            protocol_id: ProtocolId(val!(protocol_id, protocol_id, row)),
            domain_id: DomainId(val!(domain_id, domain_id, row)),
            remote_ip_id: RemoteIpId(val!(remote_ip_id, remote_ip_id, row)),
            upload_bytes: val!(upload_bytes, upload_bytes, row),
            download_bytes: val!(download_bytes, download_bytes, row),
            packets: val!(packets, packets, row),
            flow_count: val!(flow_count, flow_count, row),
            bucket_start_ms: val!(bucket_start_ms, bucket_start_ms, row),
            bucket_ms: val!(bucket_ms, bucket_ms, row),
        });
    }
    Ok(())
}
