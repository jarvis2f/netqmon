//! Stage one boundary-aligned batch of traffic facts as an immutable Parquet part.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Arc;

use arrow_array::{Array, ArrayRef, Int32Array, Int64Array, RecordBatch, UInt8Array, UInt64Array};
use netqmon_protocol::v1::{Direction, FlowScope};
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;

use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId, TrafficFact,
};
use crate::manifest::{PartDictRefs, PartEntry, fingerprint, lock_exclusive};

const ROW_GROUP_ROWS: usize = 65_536;
const BATCH_ROWS: usize = 8_192;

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
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(
            ZstdLevel::try_new(1).map_err(io::Error::other)?,
        ))
        .set_max_row_group_row_count(Some(ROW_GROUP_ROWS))
        .build();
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
    file.sync_all()?;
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
    directory.sync_all()?;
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

pub(crate) fn read_part(dir: &Path, part: &PartEntry) -> io::Result<Vec<TrafficFact>> {
    let path = dir.join(&part.filename);
    let file_bytes = File::open(&path)?.metadata()?.len();
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&path)?)
        .and_then(ParquetRecordBatchReaderBuilder::build)
        .map_err(io::Error::other)?;
    let mut facts = Vec::new();
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        for row in 0..batch.num_rows() {
            facts.push(decode_fact(&batch, row)?);
        }
    }
    if facts.len() as u64 != part.row_count
        || facts.iter().map(|fact| fact.bucket_start_ms).min() != Some(part.min_bucket_ms)
        || facts.iter().map(|fact| fact.bucket_start_ms).max() != Some(part.max_bucket_ms)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parquet rows disagree with the manifest",
        ));
    }
    if let Some(expected) = &part.dict_refs
        && compute_dict_refs(&facts) != *expected
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Parquet dict_refs disagree with the manifest",
        ));
    }
    crate::page_cache::completed_read(&path, file_bytes);
    Ok(facts)
}

fn decode_fact(batch: &RecordBatch, row: usize) -> io::Result<TrafficFact> {
    macro_rules! column {
        ($name:ident, $array:ident) => {
            batch
                .column_by_name(stringify!($name))
                .and_then(|column| column.as_any().downcast_ref::<$array>())
                .filter(|column| !column.is_null(row))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        concat!("invalid Parquet column: ", stringify!($name)),
                    )
                })?
                .value(row)
        };
    }
    let invalid_enum = |error| io::Error::new(io::ErrorKind::InvalidData, error);
    Ok(TrafficFact {
        gateway_id: GatewayId(column!(gateway_id, UInt64Array)),
        scope: FlowScope::try_from(i32::from(column!(scope, UInt8Array))).map_err(invalid_enum)?,
        direction: Direction::try_from(i32::from(column!(direction, UInt8Array)))
            .map_err(invalid_enum)?,
        protocol: column!(protocol, UInt8Array),
        ip_version: match column!(ip_version, UInt8Array) {
            4 => IpVersion::V4,
            6 => IpVersion::V6,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid IP version",
                ));
            }
        },
        device_id: DeviceId(column!(device_id, UInt64Array)),
        application_id: ApplicationId(column!(application_id, UInt64Array)),
        category_id: CategoryId(column!(category_id, UInt64Array)),
        organization_id: OrganizationId(column!(organization_id, UInt64Array)),
        protocol_id: ProtocolId(column!(protocol_id, UInt64Array)),
        domain_id: DomainId(column!(domain_id, UInt64Array)),
        remote_ip_id: RemoteIpId(column!(remote_ip_id, UInt64Array)),
        upload_bytes: column!(upload_bytes, UInt64Array),
        download_bytes: column!(download_bytes, UInt64Array),
        packets: column!(packets, UInt64Array),
        flow_count: column!(flow_count, UInt64Array),
        bucket_start_ms: column!(bucket_start_ms, Int64Array),
        bucket_ms: column!(bucket_ms, Int32Array),
    })
}
