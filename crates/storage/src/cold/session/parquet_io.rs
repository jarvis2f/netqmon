use super::*;

pub(super) fn read_page_metadata_with_size(
    path: &Path,
    budget: &SessionScanBudget,
) -> Result<(u64, ArrowReaderMetadata), QueryError> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < 8 {
        return Err(invalid_data("truncated session Parquet footer").into());
    }
    budget.charge_bytes(8)?;
    let mut footer = [0; 8];
    file.seek(SeekFrom::End(-8))?;
    file.read_exact(&mut footer)?;
    let metadata_len = u32::from_le_bytes(footer[..4].try_into().expect("four bytes"));
    let metadata_offset = len
        .checked_sub(8 + u64::from(metadata_len))
        .filter(|offset| *offset >= 4 && &footer[4..] == b"PAR1")
        .ok_or_else(|| invalid_data("invalid session Parquet footer"))?;
    budget.charge_bytes(u64::from(metadata_len))?;
    let mut metadata = vec![0; metadata_len as usize];
    file.seek(SeekFrom::Start(metadata_offset))?;
    file.read_exact(&mut metadata)?;
    let metadata = ParquetMetaDataReader::decode_metadata(&metadata).map_err(io::Error::other)?;
    let arrow_meta = ArrowReaderMetadata::try_new(Arc::new(metadata), Default::default())
        .map_err(io::Error::other)?;
    Ok((8 + u64::from(metadata_len), arrow_meta))
}

pub(super) fn read_page_metadata(
    path: &Path,
    budget: &SessionScanBudget,
) -> Result<ArrowReaderMetadata, QueryError> {
    read_page_metadata_with_size(path, budget).map(|(_, metadata)| metadata)
}

pub(super) fn page_row_group_builder(
    path: &Path,
    metadata: &ArrowReaderMetadata,
    group: usize,
    budget: &SessionScanBudget,
) -> Result<ParquetRecordBatchReaderBuilder<File>, QueryError> {
    let rg = metadata
        .metadata()
        .row_groups()
        .get(group)
        .ok_or_else(|| invalid_data("planned row_group out of range"))?;
    // The page reader can touch every column chunk even when the client only
    // consumes a prefix of the decoded rows. Reserve the full compressed group.
    let bytes = u64::try_from(rg.compressed_size()).map_err(invalid_data)?;
    budget.charge_bytes(bytes)?;
    Ok(
        ParquetRecordBatchReaderBuilder::new_with_metadata(File::open(path)?, metadata.clone())
            .with_row_groups(vec![group]),
    )
}

pub(crate) fn sort_session_rows(rows: &mut [ColdSessionRow]) {
    rows.sort_by(|a, b| {
        a.last_seen_at_ms
            .cmp(&b.last_seen_at_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
}

#[must_use]
pub(crate) fn compute_session_dict_refs(rows: &[ColdSessionRow]) -> ColdDictRefs {
    let cap = rows.len().min(4_096);
    let mut device_ids = Vec::with_capacity(cap);
    let mut application_ids = Vec::with_capacity(cap);
    let mut category_ids = Vec::with_capacity(cap);
    let mut organization_ids = Vec::with_capacity(cap);
    let mut protocol_ids = Vec::with_capacity(cap);
    let mut domain_ids = Vec::with_capacity(cap);
    let mut policy_boot_ids = Vec::new();
    let mut policy_flow_ids = Vec::new();

    for row in rows {
        device_ids.push(row.device_id);
        application_ids.push(row.application_id);
        category_ids.push(row.category_id);
        organization_ids.push(row.organization_id);
        protocol_ids.push(row.protocol_id);
        domain_ids.push(row.domain_id);
        if let Some(boot_id) = row.policy_boot_id {
            policy_boot_ids.push(boot_id);
        }
        if let Some(flow_id) = row.policy_flow_id {
            policy_flow_ids.push(flow_id);
        }
    }

    for vec in [
        &mut device_ids,
        &mut application_ids,
        &mut category_ids,
        &mut organization_ids,
        &mut protocol_ids,
        &mut domain_ids,
        &mut policy_boot_ids,
        &mut policy_flow_ids,
    ] {
        vec.sort_unstable();
        vec.dedup();
    }

    ColdDictRefs {
        device_ids,
        application_ids,
        category_ids,
        organization_ids,
        protocol_ids,
        domain_ids,
        remote_ip_ids: Vec::new(),
        policy_boot_ids,
        policy_flow_ids,
    }
}

pub(crate) fn seal_session_part_with_hasher(
    dir: &Path,
    seq: u64,
    is_cow_delta: bool,
    rows: &[ColdSessionRow],
    hasher: impl Fn(&str) -> u64,
) -> io::Result<ColdPartEntry> {
    let _lock = lock_exclusive(dir, ArchiveKind::Sessions)?;
    let (entry, mut temporary) =
        stage_session_part(dir, seq, is_cow_delta, rows, hasher, &mut |_| Ok(()))?;
    temporary.cleanup = false;
    temporary.finalize(dir, &entry)?;
    crate::sync_all(&File::open(dir)?)?;
    Ok(entry)
}

pub(super) struct SessionPartTemps {
    parquet: PathBuf,
    index: PathBuf,
    cleanup: bool,
}

impl SessionPartTemps {
    pub(super) fn finalize(&self, dir: &Path, entry: &ColdPartEntry) -> io::Result<()> {
        finalize_temp_file(
            &self.parquet,
            &dir.join(&entry.filename),
            entry.size_bytes,
            &entry.sha256,
        )?;
        finalize_temp_file(
            &self.index,
            &dir.join(&entry.index_filename),
            entry.index_size_bytes,
            &entry.index_sha256,
        )
    }
}

impl Drop for SessionPartTemps {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_file(&self.parquet);
            let _ = fs::remove_file(&self.index);
        }
    }
}

pub(super) struct ReservedWriter<'a, F> {
    file: &'a mut File,
    reserve: &'a mut F,
}

impl<F: FnMut(u64) -> io::Result<()>> Write for ReservedWriter<'_, F> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        (self.reserve)(data.len() as u64)?;
        self.file.write_all(data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

pub(super) fn parquet_write_error(error: parquet::errors::ParquetError) -> io::Error {
    match error {
        parquet::errors::ParquetError::External(error) => match error.downcast::<io::Error>() {
            Ok(error) => *error,
            Err(error) => io::Error::other(error),
        },
        error => io::Error::other(error),
    }
}

fn session_writer_properties() -> WriterProperties {
    static PROPERTIES: std::sync::OnceLock<WriterProperties> = std::sync::OnceLock::new();
    PROPERTIES
        .get_or_init(|| {
            let mut builder = WriterProperties::builder()
                .set_compression(Compression::ZSTD(
                    ZstdLevel::try_new(1).expect("static zstd level is valid"),
                ))
                .set_max_row_group_row_count(Some(SESSION_ROW_GROUP_ROWS))
                .set_statistics_enabled(EnabledStatistics::Page)
                .set_column_statistics_enabled(
                    ColumnPath::from("last_seen_at_ms"),
                    EnabledStatistics::Page,
                )
                .set_column_statistics_enabled(
                    ColumnPath::from("started_at_ms"),
                    EnabledStatistics::Page,
                );
            for column in [
                "session_id",
                "client_ip",
                "remote_ip",
                "started_at_ms",
                "last_seen_at_ms",
                "ended_at_ms",
                "policy_flow_id",
                "upload_bytes",
                "download_bytes",
                "packets",
                "evidence_json",
                "app_conf",
                "org_conf",
                "proto_conf",
                "conf",
            ] {
                builder = builder.set_column_dictionary_enabled(ColumnPath::from(column), false);
            }
            builder.build()
        })
        .clone()
}

#[allow(clippy::too_many_lines)]
pub(super) fn stage_session_part(
    dir: &Path,
    seq: u64,
    is_cow_delta: bool,
    rows: &[ColdSessionRow],
    hasher: impl Fn(&str) -> u64,
    reserve: &mut (impl FnMut(u64) -> io::Result<()> + Send),
) -> io::Result<(ColdPartEntry, SessionPartTemps)> {
    if rows.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot seal empty session part",
        ));
    }
    let gateway_id = rows[0].gateway_id;
    let hour_bucket_ms = rows[0].hour_bucket_ms();
    let mut min_started = rows[0].started_at_ms;
    let mut max_started = rows[0].started_at_ms;
    let mut min_last_seen = rows[0].last_seen_at_ms;
    let mut max_last_seen = rows[0].last_seen_at_ms;

    for (idx, row) in rows.iter().enumerate() {
        row.validate()?;
        if row.gateway_id != gateway_id || row.hour_bucket_ms() != hour_bucket_ms {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "session part rows must belong to one (gateway_id, hour_bucket_ms) partition",
            ));
        }
        if idx > 0 {
            let prev = &rows[idx - 1];
            if (prev.last_seen_at_ms, prev.session_id.as_str())
                > (row.last_seen_at_ms, row.session_id.as_str())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "session part rows must be sorted by (last_seen_at_ms, session_id)",
                ));
            }
        }
        min_started = min_started.min(row.started_at_ms);
        max_started = max_started.max(row.started_at_ms);
        min_last_seen = min_last_seen.min(row.last_seen_at_ms);
        max_last_seen = max_last_seen.max(row.last_seen_at_ms);
    }

    let row_count = rows.len() as u64;
    let filename = ColdPartEntry::part_filename(
        ArchiveKind::Sessions,
        gateway_id,
        hour_bucket_ms,
        seq,
        is_cow_delta,
    );
    let index_filename = ColdPartEntry::sidecar_filename(
        ArchiveKind::Sessions,
        gateway_id,
        hour_bucket_ms,
        seq,
        is_cow_delta,
    );
    let temporary = SessionPartTemps {
        parquet: dir.join(format!("{filename}.tmp")),
        index: dir.join(format!("{index_filename}.tmp")),
        cleanup: true,
    };
    let mut file = File::create(&temporary.parquet)?;
    let mut batches = rows.chunks(SESSION_BATCH_ROWS).map(session_batch);
    let first_batch = batches.next().expect("non-empty rows")?;
    let schema = first_batch.schema();
    let props = session_writer_properties();
    let mut writer = ArrowWriter::try_new(
        ReservedWriter {
            file: &mut file,
            reserve,
        },
        Arc::clone(&schema),
        Some(props),
    )
    .map_err(parquet_write_error)?;
    writer.write(&first_batch).map_err(parquet_write_error)?;
    drop(first_batch);
    for batch in batches {
        writer.write(&batch?).map_err(parquet_write_error)?;
    }
    writer.close().map_err(parquet_write_error)?;
    crate::sync_all(&file)?;

    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&temporary.parquet)?)
        .map_err(io::Error::other)?;
    let footer_rows = reader.metadata().file_metadata().num_rows();
    if u64::try_from(footer_rows) != Ok(row_count) || *reader.schema() != schema {
        return Err(invalid_data(
            "staged session Parquet footer disagrees with schema or row count",
        ));
    }

    let rg_sizes: Vec<usize> = reader
        .metadata()
        .row_groups()
        .iter()
        .map(|rg| usize::try_from(rg.num_rows()).map_err(invalid_data))
        .collect::<io::Result<Vec<_>>>()?;
    if rg_sizes.iter().sum::<usize>() != rows.len() {
        return Err(invalid_data(
            "staged session Parquet row group row sum disagrees with input",
        ));
    }

    write_sidx_temp(&temporary.index, rows, &rg_sizes, hasher, reserve)?;

    let (size_bytes, sha256) = fingerprint(&temporary.parquet)?;
    let (index_size_bytes, index_sha256) = fingerprint(&temporary.index)?;
    crate::page_cache::dontneed(&file);
    drop(file);

    let dict_refs = compute_session_dict_refs(rows);

    Ok((
        ColdPartEntry {
            gateway_id,
            hour_bucket_ms,
            seq,
            is_cow_delta,
            filename,
            row_count,
            size_bytes,
            sha256,
            index_filename,
            index_size_bytes,
            index_sha256,
            stats: ColdPartStats::Sessions {
                min_started_at_ms: min_started,
                max_started_at_ms: max_started,
                min_last_seen_ms: min_last_seen,
                max_last_seen_ms: max_last_seen,
            },
            dict_refs: Some(dict_refs),
        },
        temporary,
    ))
}

pub(super) fn session_batch(rows: &[ColdSessionRow]) -> io::Result<RecordBatch> {
    macro_rules! col {
        ($name:expr, $array:ident, |$r:ident| $val:expr) => {
            (
                $name,
                Arc::new($array::from_iter_values(rows.iter().map(|$r| $val))) as ArrayRef,
                false,
            )
        };
    }
    macro_rules! opt_col {
        ($name:expr, $array:ident, |$r:ident| $val:expr) => {
            (
                $name,
                Arc::new($array::from_iter(rows.iter().map(|$r| $val))) as ArrayRef,
                true,
            )
        };
    }
    RecordBatch::try_from_iter_with_nullable([
        col!("session_id", StringArray, |r| r.session_id.as_str()),
        col!("gateway_id", UInt64Array, |r| r.gateway_id),
        col!("ip_version", UInt8Array, |r| r.ip_version),
        col!("protocol", UInt8Array, |r| r.protocol),
        col!("client_ip", BinaryArray, |r| r.client_ip.as_slice()),
        col!("client_port", UInt16Array, |r| r.client_port),
        col!("remote_ip", BinaryArray, |r| r.remote_ip.as_slice()),
        col!("remote_port", UInt16Array, |r| r.remote_port),
        col!("direction", UInt8Array, |r| r.direction),
        col!("started_at_ms", Int64Array, |r| r.started_at_ms),
        col!("last_seen_at_ms", Int64Array, |r| r.last_seen_at_ms),
        opt_col!("ended_at_ms", Int64Array, |r| r.ended_at_ms),
        col!("lifecycle", UInt8Array, |r| r.lifecycle),
        col!("scope", UInt8Array, |r| r.scope),
        opt_col!("policy_boot_id", UInt64Array, |r| r.policy_boot_id),
        opt_col!("policy_flow_id", UInt64Array, |r| r.policy_flow_id),
        col!("device_id", UInt64Array, |r| r.device_id),
        col!("application_id", UInt64Array, |r| r.application_id),
        col!("category_id", UInt64Array, |r| r.category_id),
        col!("organization_id", UInt64Array, |r| r.organization_id),
        col!("protocol_id", UInt64Array, |r| r.protocol_id),
        col!("domain_id", UInt64Array, |r| r.domain_id),
        col!("upload_bytes", UInt64Array, |r| r.upload_bytes),
        col!("download_bytes", UInt64Array, |r| r.download_bytes),
        col!("packets", UInt64Array, |r| r.packets),
        col!("revision", UInt64Array, |r| r.revision),
        col!("path_type", Int32Array, |r| r.path_type),
        col!("nat", Int32Array, |r| r.nat),
        col!("source_segment", StringArray, |r| r.source_segment.as_str()),
        col!("destination_segment", StringArray, |r| r
            .destination_segment
            .as_str()),
        col!("traffic_role", StringArray, |r| r.traffic_role.as_str()),
        col!("reason", StringArray, |r| r.reason.as_str()),
        col!("evidence_json", StringArray, |r| r.evidence_json.as_str()),
        col!("app_conf", Float64Array, |r| r.app_conf),
        col!("org_conf", Float64Array, |r| r.org_conf),
        col!("proto_conf", Float64Array, |r| r.proto_conf),
        col!("conf", Float64Array, |r| r.conf),
        col!("traffic_event_count", UInt64Array, |r| r
            .traffic_event_count),
        col!("dropped_contributions", UInt64Array, |r| r
            .dropped_contributions),
    ])
    .map_err(io::Error::other)
}

pub(super) fn read_single_session_row(
    path: &Path,
    row_group: usize,
    row_offset: usize,
) -> io::Result<ColdSessionRow> {
    let builder =
        ParquetRecordBatchReaderBuilder::try_new(File::open(path)?).map_err(io::Error::other)?;
    if row_group >= builder.metadata().num_row_groups() {
        return Err(invalid_data("sidx row_group out of range"));
    }
    let reader = builder
        .with_row_groups(vec![row_group])
        .with_offset(row_offset)
        .with_limit(1)
        .build()
        .map_err(io::Error::other)?;
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        if batch.num_rows() > 0 {
            return decode_session_row(&batch, 0);
        }
    }
    Err(invalid_data("sidx pointed to missing row in Parquet"))
}

#[cfg(test)]
pub(super) fn read_pruned_session_rows(
    path: &Path,
    from_ms: i64,
    to_ms: i64,
) -> io::Result<(Vec<ColdSessionRow>, usize, usize)> {
    let file_bytes = File::open(path)?.metadata()?.len();
    let builder =
        ParquetRecordBatchReaderBuilder::try_new(File::open(path)?).map_err(io::Error::other)?;
    let total_rgs = builder.metadata().num_row_groups();
    let last_seen_col = builder
        .parquet_schema()
        .columns()
        .iter()
        .position(|c| c.name() == "last_seen_at_ms")
        .ok_or_else(|| invalid_data("missing last_seen_at_ms column in session Parquet"))?;

    let mut selected_rgs = Vec::new();
    for (idx, rg) in builder.metadata().row_groups().iter().enumerate() {
        let include = match rg.column(last_seen_col).statistics() {
            Some(Statistics::Int64(stats)) => {
                let min_ok = stats.max_opt().is_none_or(|&max| max >= from_ms);
                let max_ok = stats.min_opt().is_none_or(|&min| min < to_ms);
                min_ok && max_ok
            }
            _ => true,
        };
        if include {
            selected_rgs.push(idx);
        }
    }

    let decoded_rgs = selected_rgs.len();
    if selected_rgs.is_empty() {
        crate::page_cache::completed_read(path, file_bytes);
        return Ok((Vec::new(), total_rgs, 0));
    }

    let reader = builder
        .with_row_groups(selected_rgs)
        .build()
        .map_err(io::Error::other)?;
    let mut rows = Vec::new();
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        for row in 0..batch.num_rows() {
            rows.push(decode_session_row(&batch, row)?);
        }
    }
    crate::page_cache::completed_read(path, file_bytes);
    Ok((rows, total_rgs, decoded_rgs))
}

pub(super) fn read_pruned_app_client_rows(
    path: &Path,
    from_ms: i64,
    to_ms: i64,
    visit: &mut impl FnMut(&ColdAppClientRow<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let file_bytes = File::open(path)?.metadata()?.len();
    let builder =
        ParquetRecordBatchReaderBuilder::try_new(File::open(path)?).map_err(io::Error::other)?;
    let last_seen_col = builder
        .parquet_schema()
        .columns()
        .iter()
        .position(|c| c.name() == "last_seen_at_ms")
        .ok_or_else(|| invalid_data("missing last_seen_at_ms column in session Parquet"))?;
    let selected_rgs: Vec<usize> = builder
        .metadata()
        .row_groups()
        .iter()
        .enumerate()
        .filter(|(_, rg)| match rg.column(last_seen_col).statistics() {
            Some(Statistics::Int64(stats)) => {
                let min_ok = stats.max_opt().is_none_or(|&max| max >= from_ms);
                let max_ok = stats.min_opt().is_none_or(|&min| min < to_ms);
                min_ok && max_ok
            }
            _ => true,
        })
        .map(|(index, _)| index)
        .collect();
    if selected_rgs.is_empty() {
        crate::page_cache::completed_read(path, file_bytes);
        return Ok(());
    }
    let columns = [
        "session_id",
        "last_seen_at_ms",
        "application_id",
        "protocol_id",
        "device_id",
        "ip_version",
        "client_ip",
    ];
    let mask = ProjectionMask::columns(builder.parquet_schema(), columns.iter().copied());
    let reader = builder
        .with_projection(mask)
        .with_row_groups(selected_rgs)
        .with_batch_size(SESSION_BATCH_ROWS)
        .build()
        .map_err(io::Error::other)?;
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        let ids = batch
            .column_by_name("session_id")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or_else(|| invalid_data("invalid session_id column in session Parquet"))?;
        let last_seen = batch
            .column_by_name("last_seen_at_ms")
            .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
            .ok_or_else(|| invalid_data("invalid last_seen_at_ms column in session Parquet"))?;
        let application = batch
            .column_by_name("application_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid application_id column in session Parquet"))?;
        let protocol = batch
            .column_by_name("protocol_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid protocol_id column in session Parquet"))?;
        let device = batch
            .column_by_name("device_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid device_id column in session Parquet"))?;
        let ip_version = batch
            .column_by_name("ip_version")
            .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
            .ok_or_else(|| invalid_data("invalid ip_version column in session Parquet"))?;
        let client_ip = batch
            .column_by_name("client_ip")
            .and_then(|c| c.as_any().downcast_ref::<BinaryArray>())
            .ok_or_else(|| invalid_data("invalid client_ip column in session Parquet"))?;
        for row in 0..batch.num_rows() {
            let ls = last_seen.value(row);
            if ls < from_ms || ls >= to_ms {
                continue;
            }
            visit(&ColdAppClientRow {
                session_id: ids.value(row),
                last_seen_at_ms: ls,
                application_id: application.value(row),
                protocol_id: protocol.value(row),
                device_id: device.value(row),
                ip_version: ip_version.value(row),
                client_ip: client_ip.value(row),
            })?;
        }
    }
    crate::page_cache::completed_read(path, file_bytes);
    Ok(())
}

pub(super) struct ClientScanDecoded {
    pub row_groups: usize,
    pub rows: usize,
}

const CLIENT_ASSOCIATION_COLUMNS: [&str; 17] = [
    "session_id",
    "started_at_ms",
    "last_seen_at_ms",
    "protocol",
    "remote_port",
    "device_id",
    "scope",
    "ip_version",
    "remote_ip",
    "application_id",
    "protocol_id",
    "category_id",
    "domain_id",
    "upload_bytes",
    "download_bytes",
    "packets",
    "conf",
];

const CLIENT_FLOW_KEY_COLUMNS: [&str; 7] = [
    "session_id",
    "last_seen_at_ms",
    "device_id",
    "scope",
    "upload_bytes",
    "download_bytes",
    "packets",
];

fn column_index(
    schema: &parquet::schema::types::SchemaDescriptor,
    name: &str,
) -> io::Result<usize> {
    schema
        .columns()
        .iter()
        .position(|column| column.name() == name)
        .ok_or_else(|| invalid_data(format!("missing {name} column in session Parquet")))
}

fn row_group_in_window(
    metadata: &parquet::file::metadata::ParquetMetaData,
    row_group: usize,
    last_seen_col: usize,
    from_ms: i64,
    to_ms: i64,
) -> bool {
    match metadata.row_groups()[row_group]
        .column(last_seen_col)
        .statistics()
    {
        Some(Statistics::Int64(stats)) => {
            let min_ok = stats.max_opt().is_none_or(|&max| max >= from_ms);
            let max_ok = stats.min_opt().is_none_or(|&min| min < to_ms);
            min_ok && max_ok
        }
        _ => true,
    }
}

fn row_group_max_last_seen(
    metadata: &parquet::file::metadata::ParquetMetaData,
    row_group: usize,
    last_seen_col: usize,
) -> i64 {
    match metadata.row_groups()[row_group]
        .column(last_seen_col)
        .statistics()
    {
        Some(Statistics::Int64(stats)) => stats.max_opt().copied().unwrap_or(i64::MAX),
        _ => i64::MAX,
    }
}

fn reserve_projection(
    metadata: &parquet::file::metadata::ParquetMetaData,
    row_group: usize,
    columns: &[&str],
    budget: &SessionScanBudget,
) -> Result<(), QueryError> {
    let schema = metadata.file_metadata().schema_descr();
    let rg = &metadata.row_groups()[row_group];
    let mut bytes = 0u64;
    for name in columns {
        let index = column_index(schema, name)?;
        bytes = bytes
            .saturating_add(u64::try_from(rg.column(index).compressed_size()).unwrap_or(u64::MAX));
    }
    budget.charge_bytes(bytes)
}

fn charge_batch(batch: &RecordBatch, budget: &SessionScanBudget) -> Result<(), QueryError> {
    let bytes = batch
        .columns()
        .iter()
        .map(|column| column.get_buffer_memory_size() as u64)
        .fold(0, u64::saturating_add);
    budget.charge_bytes(bytes)?;
    budget.charge_rows(batch.num_rows())
}

fn row_group_may_contain_device(
    metadata: &parquet::file::metadata::ParquetMetaData,
    row_group: usize,
    device_col: usize,
    device_id: u64,
) -> bool {
    match metadata.row_groups()[row_group]
        .column(device_col)
        .statistics()
    {
        Some(Statistics::Int64(stats)) => {
            if let (Some(&min), Some(&max)) = (stats.min_opt(), stats.max_opt())
                && min >= 0
                && max >= 0
            {
                let min_u = min as u64;
                let max_u = max as u64;
                return min_u <= device_id && device_id <= max_u;
            }
            true
        }
        _ => true,
    }
}

/// Stream the association projection of one cold part for a single device.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn read_pruned_client_association_rows(
    path: &Path,
    metadata: &ArrowReaderMetadata,
    from_ms: i64,
    to_ms: i64,
    device_id: u64,
    scope: Option<u8>,
    budget: &SessionScanBudget,
    visit: &mut impl FnMut(&ColdClientAssociationRow<'_>) -> Result<(), QueryError>,
) -> Result<ClientScanDecoded, QueryError> {
    let schema = metadata.parquet_schema().clone();
    let last_seen_col = column_index(&schema, "last_seen_at_ms")?;
    let device_col = column_index(&schema, "device_id")?;
    let mut selected = Vec::new();
    for row_group in 0..metadata.metadata().row_groups().len() {
        if !row_group_in_window(
            metadata.metadata(),
            row_group,
            last_seen_col,
            from_ms,
            to_ms,
        ) || !row_group_may_contain_device(metadata.metadata(), row_group, device_col, device_id)
        {
            continue;
        }
        reserve_projection(
            metadata.metadata(),
            row_group,
            &CLIENT_ASSOCIATION_COLUMNS,
            budget,
        )?;
        selected.push(row_group);
    }
    if selected.is_empty() {
        return Ok(ClientScanDecoded {
            row_groups: 0,
            rows: 0,
        });
    }
    let row_groups = selected.len();
    let mask = ProjectionMask::columns(&schema, CLIENT_ASSOCIATION_COLUMNS);
    let reader =
        ParquetRecordBatchReaderBuilder::new_with_metadata(File::open(path)?, metadata.clone())
            .with_projection(mask)
            .with_row_groups(selected)
            .with_batch_size(SESSION_BATCH_ROWS)
            .build()
            .map_err(io::Error::other)?;
    let mut decoded_rows = 0usize;
    for batch in reader {
        budget.check_deadline()?;
        let batch = batch.map_err(io::Error::other)?;
        charge_batch(&batch, budget)?;
        decoded_rows += batch.num_rows();
        let ids = batch
            .column_by_name("session_id")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or_else(|| invalid_data("invalid session_id column in session Parquet"))?;
        let started = batch
            .column_by_name("started_at_ms")
            .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
            .ok_or_else(|| invalid_data("invalid started_at_ms column in session Parquet"))?;
        let last_seen = batch
            .column_by_name("last_seen_at_ms")
            .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
            .ok_or_else(|| invalid_data("invalid last_seen_at_ms column in session Parquet"))?;
        let transport_protocols = batch
            .column_by_name("protocol")
            .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
            .ok_or_else(|| invalid_data("invalid protocol column in session Parquet"))?;
        let remote_ports = batch
            .column_by_name("remote_port")
            .and_then(|c| c.as_any().downcast_ref::<UInt16Array>())
            .ok_or_else(|| invalid_data("invalid remote_port column in session Parquet"))?;
        let devices = batch
            .column_by_name("device_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid device_id column in session Parquet"))?;
        let scopes = batch
            .column_by_name("scope")
            .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
            .ok_or_else(|| invalid_data("invalid scope column in session Parquet"))?;
        let ip_versions = batch
            .column_by_name("ip_version")
            .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
            .ok_or_else(|| invalid_data("invalid ip_version column in session Parquet"))?;
        let remote_ips = batch
            .column_by_name("remote_ip")
            .and_then(|c| c.as_any().downcast_ref::<BinaryArray>())
            .ok_or_else(|| invalid_data("invalid remote_ip column in session Parquet"))?;
        let applications = batch
            .column_by_name("application_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid application_id column in session Parquet"))?;
        let protocols = batch
            .column_by_name("protocol_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid protocol_id column in session Parquet"))?;
        let categories = batch
            .column_by_name("category_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid category_id column in session Parquet"))?;
        let domains = batch
            .column_by_name("domain_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid domain_id column in session Parquet"))?;
        let uploads = batch
            .column_by_name("upload_bytes")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid upload_bytes column in session Parquet"))?;
        let downloads = batch
            .column_by_name("download_bytes")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid download_bytes column in session Parquet"))?;
        let packets = batch
            .column_by_name("packets")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid packets column in session Parquet"))?;
        let confidences = batch
            .column_by_name("conf")
            .and_then(|c| c.as_any().downcast_ref::<Float64Array>())
            .ok_or_else(|| invalid_data("invalid conf column in session Parquet"))?;
        for row in 0..batch.num_rows() {
            if devices.value(row) != device_id {
                continue;
            }
            let last_seen_at_ms = last_seen.value(row);
            if last_seen_at_ms < from_ms || last_seen_at_ms >= to_ms {
                continue;
            }
            if scope.is_some_and(|scope| scopes.value(row) != scope) {
                continue;
            }
            if !crate::store::has_traffic(
                uploads.value(row),
                downloads.value(row),
                packets.value(row),
            ) {
                continue;
            }
            visit(&ColdClientAssociationRow {
                session_id: ids.value(row),
                started_at_ms: started.value(row),
                last_seen_at_ms,
                protocol: transport_protocols.value(row),
                remote_port: remote_ports.value(row),
                ip_version: ip_versions.value(row),
                remote_ip: remote_ips.value(row),
                application_id: applications.value(row),
                protocol_id: protocols.value(row),
                category_id: categories.value(row),
                domain_id: domains.value(row),
                upload_bytes: uploads.value(row),
                download_bytes: downloads.value(row),
                packets: packets.value(row),
                confidence: confidences.value(row),
            })?;
        }
    }
    Ok(ClientScanDecoded {
        row_groups,
        rows: decoded_rows,
    })
}

/// Stream lightweight keys of one cold part from its newest row group down,
/// invoking `stop` with each row group's maximum last-seen before decoding it.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn read_pruned_client_flow_keys(
    path: &Path,
    metadata: &ArrowReaderMetadata,
    from_ms: i64,
    to_ms: i64,
    device_id: u64,
    scope: Option<u8>,
    budget: &SessionScanBudget,
    visit: &mut impl FnMut(usize, usize, &ColdClientFlowKey<'_>) -> Result<(), QueryError>,
    stop: &mut impl FnMut(i64) -> bool,
) -> Result<ClientScanDecoded, QueryError> {
    let schema = metadata.parquet_schema().clone();
    let last_seen_col = column_index(&schema, "last_seen_at_ms")?;
    let device_col = column_index(&schema, "device_id")?;
    let mut row_groups = 0usize;
    let mut decoded_rows = 0usize;
    for row_group in (0..metadata.metadata().row_groups().len()).rev() {
        if !row_group_in_window(
            metadata.metadata(),
            row_group,
            last_seen_col,
            from_ms,
            to_ms,
        ) || !row_group_may_contain_device(metadata.metadata(), row_group, device_col, device_id)
        {
            continue;
        }
        if stop(row_group_max_last_seen(
            metadata.metadata(),
            row_group,
            last_seen_col,
        )) {
            break;
        }
        reserve_projection(
            metadata.metadata(),
            row_group,
            &CLIENT_FLOW_KEY_COLUMNS,
            budget,
        )?;
        row_groups += 1;
        let mask = ProjectionMask::columns(&schema, CLIENT_FLOW_KEY_COLUMNS);
        let reader =
            ParquetRecordBatchReaderBuilder::new_with_metadata(File::open(path)?, metadata.clone())
                .with_projection(mask)
                .with_row_groups(vec![row_group])
                .with_batch_size(SESSION_BATCH_ROWS)
                .build()
                .map_err(io::Error::other)?;
        let mut base = 0usize;
        for batch in reader {
            budget.check_deadline()?;
            let batch = batch.map_err(io::Error::other)?;
            charge_batch(&batch, budget)?;
            decoded_rows += batch.num_rows();
            let ids = batch
                .column_by_name("session_id")
                .and_then(|c| c.as_any().downcast_ref::<StringArray>())
                .ok_or_else(|| invalid_data("invalid session_id column in session Parquet"))?;
            let last_seen = batch
                .column_by_name("last_seen_at_ms")
                .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
                .ok_or_else(|| invalid_data("invalid last_seen_at_ms column in session Parquet"))?;
            let devices = batch
                .column_by_name("device_id")
                .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
                .ok_or_else(|| invalid_data("invalid device_id column in session Parquet"))?;
            let scopes = batch
                .column_by_name("scope")
                .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
                .ok_or_else(|| invalid_data("invalid scope column in session Parquet"))?;
            let uploads = batch
                .column_by_name("upload_bytes")
                .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
                .ok_or_else(|| invalid_data("invalid upload_bytes column in session Parquet"))?;
            let downloads = batch
                .column_by_name("download_bytes")
                .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
                .ok_or_else(|| invalid_data("invalid download_bytes column in session Parquet"))?;
            let packets = batch
                .column_by_name("packets")
                .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
                .ok_or_else(|| invalid_data("invalid packets column in session Parquet"))?;
            for row in 0..batch.num_rows() {
                let last_seen_at_ms = last_seen.value(row);
                if last_seen_at_ms < from_ms || last_seen_at_ms >= to_ms {
                    continue;
                }
                if devices.value(row) != device_id {
                    continue;
                }
                if scope.is_some_and(|scope| scopes.value(row) != scope) {
                    continue;
                }
                if !crate::store::has_traffic(
                    uploads.value(row),
                    downloads.value(row),
                    packets.value(row),
                ) {
                    continue;
                }
                let row_offset = base + row;
                visit(
                    row_group,
                    row_offset,
                    &ColdClientFlowKey {
                        session_id: ids.value(row),
                        last_seen_at_ms,
                    },
                )?;
            }
            base += batch.num_rows();
        }
    }
    Ok(ClientScanDecoded {
        row_groups,
        rows: decoded_rows,
    })
}

/// Borrowed columns required by recognition diagnostics summaries.
#[derive(Debug)]
pub(crate) struct ColdRecognitionRow<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
    pub(crate) packets: u64,
    pub(crate) application_id: u64,
    pub(crate) protocol_id: u64,
    pub(crate) domain_id: u64,
    pub(crate) evidence_json: &'a str,
}

const RECOGNITION_COLUMNS: [&str; 9] = [
    "session_id",
    "last_seen_at_ms",
    "upload_bytes",
    "download_bytes",
    "packets",
    "application_id",
    "protocol_id",
    "domain_id",
    "evidence_json",
];

/// Stream only the 9 columns needed for recognition diagnostics from one cold
/// session Parquet file, pruning row groups by `last_seen_at_ms` and reusing
/// cached Parquet footer metadata.
pub(super) fn read_pruned_recognition_rows(
    path: &Path,
    metadata: &ArrowReaderMetadata,
    from_ms: i64,
    to_ms: i64,
    visit: &mut impl FnMut(&ColdRecognitionRow<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let schema = metadata.parquet_schema().clone();
    let last_seen_col = column_index(&schema, "last_seen_at_ms")?;
    let mut selected = Vec::new();
    for row_group in 0..metadata.metadata().row_groups().len() {
        if row_group_in_window(
            metadata.metadata(),
            row_group,
            last_seen_col,
            from_ms,
            to_ms,
        ) {
            selected.push(row_group);
        }
    }
    if selected.is_empty() {
        return Ok(());
    }
    let mask = ProjectionMask::columns(&schema, RECOGNITION_COLUMNS);
    let reader =
        ParquetRecordBatchReaderBuilder::new_with_metadata(File::open(path)?, metadata.clone())
            .with_projection(mask)
            .with_row_groups(selected)
            .with_batch_size(SESSION_BATCH_ROWS)
            .build()
            .map_err(io::Error::other)?;
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        let ids = batch
            .column_by_name("session_id")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or_else(|| invalid_data("invalid session_id column in session Parquet"))?;
        let last_seen = batch
            .column_by_name("last_seen_at_ms")
            .and_then(|c| c.as_any().downcast_ref::<Int64Array>())
            .ok_or_else(|| invalid_data("invalid last_seen_at_ms column in session Parquet"))?;
        let uploads = batch
            .column_by_name("upload_bytes")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid upload_bytes column in session Parquet"))?;
        let downloads = batch
            .column_by_name("download_bytes")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid download_bytes column in session Parquet"))?;
        let packets = batch
            .column_by_name("packets")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid packets column in session Parquet"))?;
        let applications = batch
            .column_by_name("application_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid application_id column in session Parquet"))?;
        let protocols = batch
            .column_by_name("protocol_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid protocol_id column in session Parquet"))?;
        let domains = batch
            .column_by_name("domain_id")
            .and_then(|c| c.as_any().downcast_ref::<UInt64Array>())
            .ok_or_else(|| invalid_data("invalid domain_id column in session Parquet"))?;
        let evidences = batch
            .column_by_name("evidence_json")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>())
            .ok_or_else(|| invalid_data("invalid evidence_json column in session Parquet"))?;
        for row in 0..batch.num_rows() {
            let last_seen_at_ms = last_seen.value(row);
            if last_seen_at_ms < from_ms || last_seen_at_ms >= to_ms {
                continue;
            }
            visit(&ColdRecognitionRow {
                session_id: ids.value(row),
                upload_bytes: uploads.value(row),
                download_bytes: downloads.value(row),
                packets: packets.value(row),
                application_id: applications.value(row),
                protocol_id: protocols.value(row),
                domain_id: domains.value(row),
                evidence_json: evidences.value(row),
            })?;
        }
    }
    Ok(())
}

/// Decode the selected row offsets of one cold row group exactly once.
pub(super) fn materialize_pruned_flow_rows(
    path: &Path,
    metadata: &ArrowReaderMetadata,
    row_group: usize,
    offsets: &[usize],
    budget: &SessionScanBudget,
) -> Result<Vec<ColdSessionRow>, QueryError> {
    if offsets.is_empty() {
        return Ok(Vec::new());
    }
    let rg = metadata
        .metadata()
        .row_groups()
        .get(row_group)
        .ok_or_else(|| invalid_data("materialize row_group out of range"))?;
    let rg_rows = usize::try_from(rg.num_rows()).map_err(invalid_data)?;
    budget.charge_bytes(u64::try_from(rg.compressed_size()).map_err(invalid_data)?)?;
    let selection = build_row_selection(offsets, rg_rows);
    let reader =
        ParquetRecordBatchReaderBuilder::new_with_metadata(File::open(path)?, metadata.clone())
            .with_row_groups(vec![row_group])
            .with_row_selection(selection)
            .build()
            .map_err(io::Error::other)?;
    let mut rows = Vec::with_capacity(offsets.len());
    for batch in reader {
        budget.check_deadline()?;
        let batch = batch.map_err(io::Error::other)?;
        let bytes = batch
            .columns()
            .iter()
            .map(|column| column.get_buffer_memory_size() as u64)
            .fold(0, u64::saturating_add);
        budget.charge_bytes(bytes)?;
        for row in 0..batch.num_rows() {
            rows.push(decode_session_row(&batch, row)?);
        }
    }
    Ok(rows)
}

pub(super) fn read_all_session_rows(path: &Path) -> io::Result<Vec<ColdSessionRow>> {
    let file_bytes = File::open(path)?.metadata()?.len();
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)
        .and_then(ParquetRecordBatchReaderBuilder::build)
        .map_err(io::Error::other)?;
    let mut rows = Vec::new();
    for batch in reader {
        let batch = batch.map_err(io::Error::other)?;
        for row in 0..batch.num_rows() {
            rows.push(decode_session_row(&batch, row)?);
        }
    }
    crate::page_cache::completed_read(path, file_bytes);
    Ok(rows)
}

pub(super) fn decode_session_row(batch: &RecordBatch, row: usize) -> io::Result<ColdSessionRow> {
    macro_rules! req {
        ($name:expr, $array:ident) => {
            batch
                .column_by_name($name)
                .and_then(|c| c.as_any().downcast_ref::<$array>())
                .filter(|c| !c.is_null(row))
                .ok_or_else(|| invalid_data(concat!("invalid session Parquet column: ", $name)))?
                .value(row)
        };
    }
    macro_rules! opt {
        ($name:expr, $array:ident) => {{
            let col = batch
                .column_by_name($name)
                .and_then(|c| c.as_any().downcast_ref::<$array>())
                .ok_or_else(|| invalid_data(concat!("invalid session Parquet column: ", $name)))?;
            if col.is_null(row) {
                None
            } else {
                Some(col.value(row))
            }
        }};
    }

    let decoded = ColdSessionRow {
        session_id: req!("session_id", StringArray).to_owned(),
        gateway_id: req!("gateway_id", UInt64Array),
        ip_version: req!("ip_version", UInt8Array),
        protocol: req!("protocol", UInt8Array),
        client_ip: req!("client_ip", BinaryArray).to_vec(),
        client_port: req!("client_port", UInt16Array),
        remote_ip: req!("remote_ip", BinaryArray).to_vec(),
        remote_port: req!("remote_port", UInt16Array),
        direction: req!("direction", UInt8Array),
        started_at_ms: req!("started_at_ms", Int64Array),
        last_seen_at_ms: req!("last_seen_at_ms", Int64Array),
        ended_at_ms: opt!("ended_at_ms", Int64Array),
        lifecycle: req!("lifecycle", UInt8Array),
        scope: req!("scope", UInt8Array),
        policy_boot_id: opt!("policy_boot_id", UInt64Array),
        policy_flow_id: opt!("policy_flow_id", UInt64Array),
        device_id: req!("device_id", UInt64Array),
        application_id: req!("application_id", UInt64Array),
        category_id: req!("category_id", UInt64Array),
        organization_id: req!("organization_id", UInt64Array),
        protocol_id: req!("protocol_id", UInt64Array),
        domain_id: req!("domain_id", UInt64Array),
        upload_bytes: req!("upload_bytes", UInt64Array),
        download_bytes: req!("download_bytes", UInt64Array),
        packets: req!("packets", UInt64Array),
        revision: req!("revision", UInt64Array),
        path_type: req!("path_type", Int32Array),
        nat: req!("nat", Int32Array),
        source_segment: req!("source_segment", StringArray).to_owned(),
        destination_segment: req!("destination_segment", StringArray).to_owned(),
        traffic_role: req!("traffic_role", StringArray).to_owned(),
        reason: req!("reason", StringArray).to_owned(),
        evidence_json: req!("evidence_json", StringArray).to_owned(),
        app_conf: req!("app_conf", Float64Array),
        org_conf: req!("org_conf", Float64Array),
        proto_conf: req!("proto_conf", Float64Array),
        conf: req!("conf", Float64Array),
        traffic_event_count: req!("traffic_event_count", UInt64Array),
        dropped_contributions: req!("dropped_contributions", UInt64Array),
    };
    decoded.validate()?;
    Ok(decoded)
}
