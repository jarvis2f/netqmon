//! Pure Rust columnar query execution over `HotAggregator` and pinned Parquet parts.

#[cfg(test)]
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use arrow_array::{Array, Int32Array, Int64Array, RecordBatch, UInt8Array, UInt64Array};
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use crate::aggregate::HotAggregator;
use crate::dictionary::DictionaryKind;
use crate::engine::TrafficEngine;
use crate::fact::{ApplicationId, CategoryId, DeviceId, ProtocolId, TrafficFact};
use crate::manifest::PartEntry;

use super::{
    Dimension, FactKey, FactRow, PartCache, PartRollupSummaryRow, PartSummaryKind, QueryError,
    QueryLimits, QueryPlan, RollupProjection, RollupRow, TierSlice, TimeWindow, VerifiedPart,
    chart_bucket_ms, check_deadline, check_deadline_io, decode_key,
};

const PARQUET_BATCH_ROWS: usize = 8_192;

#[cfg(test)]
thread_local! {
    pub(super) static RUST_DECODED_ROW_GROUPS: Cell<usize> = const { Cell::new(0) };
}

#[derive(Clone)]
pub(super) struct VerifiedPartTarget {
    pub part: PartEntry,
    pub path: PathBuf,
    pub selected_row_groups: Arc<[usize]>,
    pub verified_key: Option<VerifiedPart>,
}

pub(super) struct RustQueryInput<'a> {
    pub dir: &'a Path,
    pub limits: QueryLimits,
    pub hot: Option<TimeWindow>,
    pub hot_aggregator: &'a HotAggregator,
    pub archive_window: TimeWindow,
    pub dirty_buckets: &'a BTreeSet<i64>,
    pub parts: &'a [VerifiedPartTarget],
}

enum KeyColumns<'a> {
    ConstZero,
    U64(&'a UInt64Array),
    U8(&'a UInt8Array),
    PairU64(&'a UInt64Array, &'a UInt64Array),
}

impl<'a> KeyColumns<'a> {
    fn from_batch(batch: &'a RecordBatch, dimension: Dimension) -> io::Result<Self> {
        Ok(match dimension {
            Dimension::Total => Self::ConstZero,
            Dimension::Gateway => Self::U64(typed_col::<UInt64Array>(batch, "gateway_id")?),
            Dimension::Scope => Self::U8(typed_col::<UInt8Array>(batch, "scope")?),
            Dimension::Direction => Self::U8(typed_col::<UInt8Array>(batch, "direction")?),
            Dimension::TransportProtocol => Self::U8(typed_col::<UInt8Array>(batch, "protocol")?),
            Dimension::IpVersion => Self::U8(typed_col::<UInt8Array>(batch, "ip_version")?),
            Dimension::Device => Self::U64(typed_col::<UInt64Array>(batch, "device_id")?),
            Dimension::Application => Self::U64(typed_col::<UInt64Array>(batch, "application_id")?),
            Dimension::Category => Self::U64(typed_col::<UInt64Array>(batch, "category_id")?),
            Dimension::Organization => {
                Self::U64(typed_col::<UInt64Array>(batch, "organization_id")?)
            }
            Dimension::Protocol => Self::U64(typed_col::<UInt64Array>(batch, "protocol_id")?),
            Dimension::ApplicationProtocol => Self::PairU64(
                typed_col::<UInt64Array>(batch, "application_id")?,
                typed_col::<UInt64Array>(batch, "protocol_id")?,
            ),
            Dimension::Domain => Self::U64(typed_col::<UInt64Array>(batch, "domain_id")?),
            Dimension::Destination => Self::U64(typed_col::<UInt64Array>(batch, "remote_ip_id")?),
        })
    }

    #[inline]
    fn get(&self, row: usize) -> (u64, u64) {
        match self {
            Self::ConstZero => (0, 0),
            Self::U64(col) => (col.value(row), 0),
            Self::U8(col) => (u64::from(col.value(row)), 0),
            Self::PairU64(first, second) => (first.value(row), second.value(row)),
        }
    }
}

pub(super) fn typed_col<'a, T: Array + 'static>(
    batch: &'a RecordBatch,
    name: &str,
) -> io::Result<&'a T> {
    let array = batch.column_by_name(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing Parquet column: {name}"),
        )
    })?;
    if array.null_count() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected NULL in Parquet column: {name}"),
        ));
    }
    array.as_any().downcast_ref::<T>().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected Parquet column type: {name}"),
        )
    })
}

pub(super) fn dimension_column_names(dimension: Dimension) -> &'static [&'static str] {
    match dimension {
        Dimension::Total => &[],
        Dimension::Gateway => &["gateway_id"],
        Dimension::Scope => &["scope"],
        Dimension::Direction => &["direction"],
        Dimension::TransportProtocol => &["protocol"],
        Dimension::IpVersion => &["ip_version"],
        Dimension::Device => &["device_id"],
        Dimension::Application => &["application_id"],
        Dimension::Category => &["category_id"],
        Dimension::Organization => &["organization_id"],
        Dimension::Protocol => &["protocol_id"],
        Dimension::ApplicationProtocol => &["application_id", "protocol_id"],
        Dimension::Domain => &["domain_id"],
        Dimension::Destination => &["remote_ip_id"],
    }
}

pub(super) fn dimension_key_ids(dimension: Dimension, fact: &TrafficFact) -> (u64, u64) {
    let id = match dimension {
        Dimension::Total => 0,
        Dimension::Gateway => fact.gateway_id.0,
        Dimension::Scope => u64::try_from(fact.scope as i32).expect("FlowScope fits in u64"),
        Dimension::Direction => {
            u64::try_from(fact.direction as i32).expect("Direction fits in u64")
        }
        Dimension::TransportProtocol => u64::from(fact.protocol),
        Dimension::IpVersion => u64::from(fact.ip_version as u8),
        Dimension::Device => fact.device_id.0,
        Dimension::Application => fact.application_id.0,
        Dimension::Category => fact.category_id.0,
        Dimension::Organization => fact.organization_id.0,
        Dimension::Protocol => fact.protocol_id.0,
        Dimension::ApplicationProtocol => return (fact.application_id.0, fact.protocol_id.0),
        Dimension::Domain => fact.domain_id.0,
        Dimension::Destination => fact.remote_ip_id.0,
    };
    (id, 0)
}

#[inline]
pub(super) fn check_group_memory<K, V>(
    len_after_insert: usize,
    memory_limit_bytes: u64,
) -> Result<(), QueryError> {
    let entry_bytes = size_of::<K>() + size_of::<V>() + 16;
    let estimated = (len_after_insert as u64).saturating_mul(entry_bytes as u64);
    if estimated > memory_limit_bytes {
        return Err(QueryError::ResourceLimit(format!(
            "Rust query aggregate exceeds memory limit ({estimated} > {memory_limit_bytes} bytes)"
        )));
    }
    Ok(())
}

#[inline]
pub(super) fn add_u128_counters(
    totals: &mut [u128; 4],
    counts: [u64; 4],
) -> Result<(), QueryError> {
    for (total, count) in totals.iter_mut().zip(counts) {
        *total = total
            .checked_add(u128::from(count))
            .ok_or_else(|| QueryError::Io(io::Error::other("query aggregate: CounterOverflow")))?;
    }
    Ok(())
}

#[inline]
fn add_u128_totals(totals: &mut [u128; 4], counts: [u128; 4]) -> Result<(), QueryError> {
    for (total, count) in totals.iter_mut().zip(counts) {
        *total = total
            .checked_add(count)
            .ok_or_else(|| QueryError::Io(io::Error::other("query aggregate: CounterOverflow")))?;
    }
    Ok(())
}

pub(super) fn finalize_u64_counters(totals: [u128; 4]) -> Result<[u64; 4], QueryError> {
    let overflow = || QueryError::Io(io::Error::other("query aggregate: CounterOverflow"));
    Ok([
        u64::try_from(totals[0]).map_err(|_| overflow())?,
        u64::try_from(totals[1]).map_err(|_| overflow())?,
        u64::try_from(totals[2]).map_err(|_| overflow())?,
        u64::try_from(totals[3]).map_err(|_| overflow())?,
    ])
}

pub(super) fn scan_parquet_part(
    part_cache: &std::sync::Mutex<PartCache>,
    dir: &Path,
    target: &VerifiedPartTarget,
    columns: &[&str],
    deadline: Instant,
    mut on_batch: impl FnMut(&RecordBatch) -> Result<(), QueryError>,
) -> Result<(), QueryError> {
    check_deadline(deadline)?;
    if target.selected_row_groups.is_empty() {
        return Ok(());
    }
    let result = (|| -> Result<(), QueryError> {
        let file = File::open(&target.path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mask = ProjectionMask::columns(builder.parquet_schema(), columns.iter().copied());
        #[cfg(test)]
        RUST_DECODED_ROW_GROUPS.with(|count| {
            count.set(count.get() + target.selected_row_groups.len());
        });
        let reader = builder
            .with_projection(mask)
            .with_row_groups(target.selected_row_groups.to_vec())
            .with_batch_size(PARQUET_BATCH_ROWS)
            .build()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        for batch in reader {
            check_deadline(deadline)?;
            let batch = batch.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            on_batch(&batch)?;
        }
        Ok(())
    })();

    if let Err(error) = result {
        if matches!(error, QueryError::Io(_)) {
            if let Ok(mut cache) = part_cache.lock() {
                cache.invalidate(&target.path);
            }
            target
                .part
                .verify_for_query(dir, || check_deadline_io(deadline))?;
        }
        return Err(error);
    }
    Ok(())
}

pub(super) fn execute_query(
    part_cache: &std::sync::Mutex<PartCache>,
    plan: QueryPlan,
    input: RustQueryInput<'_>,
    deadline: Instant,
) -> Result<Vec<FactRow>, QueryError> {
    check_deadline(deadline)?;
    let mut groups: HashMap<(u64, u64), [u128; 4]> = HashMap::new();

    if let Some(hot_window) = input.hot {
        for (idx, fact) in input.hot_aggregator.facts(hot_window).enumerate() {
            if (idx & 1023) == 0 {
                check_deadline(deadline)?;
            }
            let fact = fact.map_err(|_| io::Error::other("hot aggregate: CounterOverflow"))?;
            let key = dimension_key_ids(plan.dimension, &fact);
            let counts = [
                fact.upload_bytes,
                fact.download_bytes,
                fact.packets,
                fact.flow_count,
            ];
            if let Some(totals) = groups.get_mut(&key) {
                add_u128_counters(totals, counts)?;
            } else {
                check_group_memory::<(u64, u64), [u128; 4]>(
                    groups.len() + 1,
                    input.limits.memory_limit_bytes,
                )?;
                groups.insert(key, counts.map(u128::from));
            }
        }
    }

    if !input.parts.is_empty() {
        let mut columns = vec![
            "bucket_start_ms",
            "upload_bytes",
            "download_bytes",
            "packets",
            "flow_count",
        ];
        columns.extend_from_slice(dimension_column_names(plan.dimension));
        let has_dirty = !input.dirty_buckets.is_empty();
        for target in input.parts {
            scan_parquet_part(part_cache, input.dir, target, &columns, deadline, |batch| {
                let bucket_start_col = typed_col::<Int64Array>(batch, "bucket_start_ms")?;
                let upload_col = typed_col::<UInt64Array>(batch, "upload_bytes")?;
                let download_col = typed_col::<UInt64Array>(batch, "download_bytes")?;
                let packets_col = typed_col::<UInt64Array>(batch, "packets")?;
                let flow_count_col = typed_col::<UInt64Array>(batch, "flow_count")?;
                let key_cols = KeyColumns::from_batch(batch, plan.dimension)?;

                for row in 0..batch.num_rows() {
                    if (row & 1023) == 0 {
                        check_deadline(deadline)?;
                    }
                    let bucket_start_ms = bucket_start_col.value(row);
                    if bucket_start_ms < input.archive_window.from_ms
                        || bucket_start_ms >= input.archive_window.to_ms
                        || (has_dirty && input.dirty_buckets.contains(&bucket_start_ms))
                    {
                        continue;
                    }
                    let key = key_cols.get(row);
                    let counts = [
                        upload_col.value(row),
                        download_col.value(row),
                        packets_col.value(row),
                        flow_count_col.value(row),
                    ];
                    if let Some(totals) = groups.get_mut(&key) {
                        add_u128_counters(totals, counts)?;
                    } else {
                        check_group_memory::<(u64, u64), [u128; 4]>(
                            groups.len() + 1,
                            input.limits.memory_limit_bytes,
                        )?;
                        groups.insert(key, counts.map(u128::from));
                    }
                }
                Ok(())
            })?;
        }
    }

    check_deadline(deadline)?;
    let mut rows = Vec::with_capacity(groups.len());
    for ((key_id, sub_id), totals) in groups {
        let [upload_bytes, download_bytes, packets, flow_count] = finalize_u64_counters(totals)?;
        let total_bytes = u128::from(upload_bytes) + u128::from(download_bytes);
        rows.push((
            (key_id, sub_id),
            total_bytes,
            [upload_bytes, download_bytes, packets, flow_count],
        ));
    }
    rows.sort_unstable_by_key(|((key_id, sub_id), total_bytes, _)| {
        (std::cmp::Reverse(*total_bytes), *key_id, *sub_id)
    });

    let mut result = Vec::with_capacity((plan.limit as usize).min(rows.len()));
    for ((key_id, sub_id), _, [upload_bytes, download_bytes, packets, flow_count]) in rows
        .into_iter()
        .skip(plan.offset as usize)
        .take(plan.limit as usize)
    {
        let key: FactKey = decode_key(plan.dimension, key_id, sub_id)?;
        result.push(FactRow {
            key,
            upload_bytes,
            download_bytes,
            packets,
            flow_count,
        });
    }
    Ok(result)
}

#[derive(Clone, Copy)]
struct RollupFilters {
    scope: Option<u8>,
    direction: Option<u8>,
    gateway_id: Option<u64>,
    device_id: Option<u64>,
    application_id: Option<u64>,
    protocol_id: Option<u64>,
    category_id: Option<u64>,
}

impl RollupFilters {
    fn is_empty(self) -> bool {
        self.scope.is_none()
            && self.direction.is_none()
            && self.gateway_id.is_none()
            && self.device_id.is_none()
            && self.application_id.is_none()
            && self.protocol_id.is_none()
            && self.category_id.is_none()
    }

    fn from_projection(projection: RollupProjection) -> Self {
        Self {
            scope: projection
                .scope
                .map(|value| u8::try_from(value as i32).expect("FlowScope fits in u8")),
            direction: projection
                .direction
                .map(|value| u8::try_from(value as i32).expect("Direction fits in u8")),
            gateway_id: projection.gateway_id.map(|id| id.0),
            device_id: projection.device_id.map(|id| id.0),
            application_id: projection.application_id.map(|id| id.0),
            protocol_id: projection.protocol_id.map(|id| id.0),
            category_id: projection.category_id.map(|id| id.0),
        }
    }

    #[inline]
    fn matches_fact(&self, fact: &TrafficFact) -> bool {
        self.scope
            .is_none_or(|value| value == u8::try_from(fact.scope as i32).unwrap_or(u8::MAX))
            && self
                .direction
                .is_none_or(|value| value == u8::try_from(fact.direction as i32).unwrap_or(u8::MAX))
            && self
                .gateway_id
                .is_none_or(|value| value == fact.gateway_id.0)
            && self.device_id.is_none_or(|value| value == fact.device_id.0)
            && self
                .application_id
                .is_none_or(|value| value == fact.application_id.0)
            && self
                .protocol_id
                .is_none_or(|value| value == fact.protocol_id.0)
            && self
                .category_id
                .is_none_or(|value| value == fact.category_id.0)
    }
}

struct BatchFilterCols<'a> {
    scope: Option<&'a UInt8Array>,
    direction: Option<&'a UInt8Array>,
    gateway_id: Option<&'a UInt64Array>,
    device_id: Option<&'a UInt64Array>,
    application_id: Option<&'a UInt64Array>,
    protocol_id: Option<&'a UInt64Array>,
    category_id: Option<&'a UInt64Array>,
}

impl<'a> BatchFilterCols<'a> {
    fn from_batch(batch: &'a RecordBatch, filters: RollupFilters) -> io::Result<Self> {
        Ok(Self {
            scope: filters
                .scope
                .map(|_| typed_col::<UInt8Array>(batch, "scope"))
                .transpose()?,
            direction: filters
                .direction
                .map(|_| typed_col::<UInt8Array>(batch, "direction"))
                .transpose()?,
            gateway_id: filters
                .gateway_id
                .map(|_| typed_col::<UInt64Array>(batch, "gateway_id"))
                .transpose()?,
            device_id: filters
                .device_id
                .map(|_| typed_col::<UInt64Array>(batch, "device_id"))
                .transpose()?,
            application_id: filters
                .application_id
                .map(|_| typed_col::<UInt64Array>(batch, "application_id"))
                .transpose()?,
            protocol_id: filters
                .protocol_id
                .map(|_| typed_col::<UInt64Array>(batch, "protocol_id"))
                .transpose()?,
            category_id: filters
                .category_id
                .map(|_| typed_col::<UInt64Array>(batch, "category_id"))
                .transpose()?,
        })
    }

    #[inline]
    fn matches_row(&self, filters: RollupFilters, row: usize) -> bool {
        self.scope
            .is_none_or(|col| Some(col.value(row)) == filters.scope)
            && self
                .direction
                .is_none_or(|col| Some(col.value(row)) == filters.direction)
            && self
                .gateway_id
                .is_none_or(|col| Some(col.value(row)) == filters.gateway_id)
            && self
                .device_id
                .is_none_or(|col| Some(col.value(row)) == filters.device_id)
            && self
                .application_id
                .is_none_or(|col| Some(col.value(row)) == filters.application_id)
            && self
                .protocol_id
                .is_none_or(|col| Some(col.value(row)) == filters.protocol_id)
            && self
                .category_id
                .is_none_or(|col| Some(col.value(row)) == filters.category_id)
    }
}

#[inline]
fn compute_chart_start_ms(
    chart_width: Option<i64>,
    bucket_start_ms: i64,
    bucket_ms: i32,
    tiers: &[TierSlice],
) -> i64 {
    let Some(width) = chart_width else {
        return 0;
    };
    let grid = bucket_start_ms.div_euclid(width).saturating_mul(width);
    if tiers.len() > 1 {
        let boundary = tiers
            .iter()
            .skip(1)
            .find(|slice| slice.tier.bucket_ms() == bucket_ms)
            .map_or(0, |slice| slice.window.from_ms);
        grid.max(boundary)
    } else {
        grid
    }
}

type RollupGroupKey = (u64, u64, u64, i64);
type RollupGroupMap = HashMap<RollupGroupKey, (i64, [u128; 4])>;

#[allow(clippy::too_many_arguments)]
fn collect_rollup_groups(
    part_cache: &std::sync::Mutex<PartCache>,
    plan: QueryPlan,
    projection: RollupProjection,
    tiers: &[TierSlice],
    input: RustQueryInput<'_>,
    unknown_domain_id: Option<u64>,
    group_budget: Option<usize>,
    deadline: Instant,
) -> Result<RollupGroupMap, QueryError> {
    check_deadline(deadline)?;
    let filters = RollupFilters::from_projection(projection);
    let chart_width = projection
        .chart_bucket_ms
        .map(|width| chart_bucket_ms(width, tiers));
    let mut groups: RollupGroupMap = HashMap::new();

    let insert_or_update = |groups: &mut RollupGroupMap,
                            key: RollupGroupKey,
                            bucket_start_ms: i64,
                            counts: [u64; 4]|
     -> Result<bool, QueryError> {
        if let Some((last, totals)) = groups.get_mut(&key) {
            *last = (*last).max(bucket_start_ms);
            add_u128_counters(totals, counts)?;
            return Ok(true);
        }
        if group_budget.is_some_and(|limit| groups.len() >= limit) {
            return Ok(false);
        }
        check_group_memory::<RollupGroupKey, (i64, [u128; 4])>(
            groups.len() + 1,
            input.limits.memory_limit_bytes,
        )?;
        groups.insert(key, (bucket_start_ms, counts.map(u128::from)));
        Ok(true)
    };

    if let Some(hot_window) = input.hot {
        let mut budget_exceeded = false;
        for (idx, fact) in input.hot_aggregator.facts(hot_window).enumerate() {
            if (idx & 1023) == 0 {
                check_deadline(deadline)?;
            }
            let fact = fact.map_err(|_| io::Error::other("hot aggregate: CounterOverflow"))?;
            if budget_exceeded || !filters.matches_fact(&fact) {
                continue;
            }
            let (mut key_id, sub_id) = dimension_key_ids(plan.dimension, &fact);
            if plan.dimension == Dimension::Domain && unknown_domain_id == Some(key_id) {
                key_id = 0;
            }
            let cat_id = if projection.application_category {
                fact.category_id.0
            } else {
                0
            };
            let chart_start_ms =
                compute_chart_start_ms(chart_width, fact.bucket_start_ms, fact.bucket_ms, tiers);
            let counts = [
                fact.upload_bytes,
                fact.download_bytes,
                fact.packets,
                fact.flow_count,
            ];
            if !insert_or_update(
                &mut groups,
                (key_id, sub_id, cat_id, chart_start_ms),
                fact.bucket_start_ms,
                counts,
            )? {
                budget_exceeded = true;
            }
        }
        if budget_exceeded {
            return Err(QueryError::ScanBudget("API rollup groups"));
        }
    }

    if !input.parts.is_empty() {
        let mut columns = vec![
            "bucket_start_ms",
            "upload_bytes",
            "download_bytes",
            "packets",
            "flow_count",
        ];
        if chart_width.is_some() {
            columns.push("bucket_ms");
        }
        if projection.application_category || filters.category_id.is_some() {
            columns.push("category_id");
        }
        if filters.scope.is_some() {
            columns.push("scope");
        }
        if filters.direction.is_some() {
            columns.push("direction");
        }
        if filters.gateway_id.is_some() {
            columns.push("gateway_id");
        }
        if filters.device_id.is_some() {
            columns.push("device_id");
        }
        if filters.application_id.is_some() {
            columns.push("application_id");
        }
        if filters.protocol_id.is_some() {
            columns.push("protocol_id");
        }
        columns.extend_from_slice(dimension_column_names(plan.dimension));
        let has_dirty = !input.dirty_buckets.is_empty();
        let summary_kind =
            if filters.is_empty() && chart_width.is_none() && !projection.application_category {
                match plan.dimension {
                    Dimension::Total => Some(PartSummaryKind::Total),
                    Dimension::ApplicationProtocol => Some(PartSummaryKind::ApplicationProtocol),
                    _ => None,
                }
            } else {
                None
            };

        for target in input.parts {
            if let (Some(kind), Some(verified_key)) = (summary_kind, target.verified_key.as_ref())
                && target.part.min_bucket_ms >= input.archive_window.from_ms
                && target.part.max_bucket_ms < input.archive_window.to_ms
                && (!has_dirty
                    || input
                        .dirty_buckets
                        .range(target.part.min_bucket_ms..=target.part.max_bucket_ms)
                        .next()
                        .is_none())
            {
                let cached = part_cache
                    .lock()
                    .ok()
                    .and_then(|mut cache| cache.get_rollup_summary(verified_key, kind));
                let summary_rows = match cached {
                    Some(rows) => rows,
                    None => {
                        let mut part_groups: HashMap<(u64, u64), (i64, [u128; 4])> = HashMap::new();
                        scan_parquet_part(
                            part_cache,
                            input.dir,
                            target,
                            &columns,
                            deadline,
                            |batch| {
                                let bucket_start_col =
                                    typed_col::<Int64Array>(batch, "bucket_start_ms")?;
                                let upload_col = typed_col::<UInt64Array>(batch, "upload_bytes")?;
                                let download_col =
                                    typed_col::<UInt64Array>(batch, "download_bytes")?;
                                let packets_col = typed_col::<UInt64Array>(batch, "packets")?;
                                let flow_count_col = typed_col::<UInt64Array>(batch, "flow_count")?;
                                let key_cols = KeyColumns::from_batch(batch, plan.dimension)?;

                                for row in 0..batch.num_rows() {
                                    if (row & 1023) == 0 {
                                        check_deadline(deadline)?;
                                    }
                                    let bucket_start_ms = bucket_start_col.value(row);
                                    let key = key_cols.get(row);
                                    let counts = [
                                        upload_col.value(row),
                                        download_col.value(row),
                                        packets_col.value(row),
                                        flow_count_col.value(row),
                                    ];
                                    if let Some((last, totals)) = part_groups.get_mut(&key) {
                                        *last = (*last).max(bucket_start_ms);
                                        add_u128_counters(totals, counts)?;
                                    } else {
                                        part_groups
                                            .insert(key, (bucket_start_ms, counts.map(u128::from)));
                                    }
                                }
                                Ok(())
                            },
                        )?;
                        let rows: Arc<[PartRollupSummaryRow]> = part_groups
                            .into_iter()
                            .map(|((key_id, sub_id), (last_bucket_ms, totals))| {
                                PartRollupSummaryRow {
                                    key_id,
                                    sub_id,
                                    last_bucket_ms,
                                    totals,
                                }
                            })
                            .collect::<Vec<_>>()
                            .into();
                        if let Ok(mut cache) = part_cache.lock() {
                            cache.insert_rollup_summary(
                                verified_key.clone(),
                                kind,
                                Arc::clone(&rows),
                            );
                        }
                        rows
                    }
                };
                for row in summary_rows.iter() {
                    let key = (row.key_id, row.sub_id, 0, 0);
                    if let Some((last, totals)) = groups.get_mut(&key) {
                        *last = (*last).max(row.last_bucket_ms);
                        add_u128_totals(totals, row.totals)?;
                    } else {
                        if group_budget.is_some_and(|limit| groups.len() >= limit) {
                            return Err(QueryError::ScanBudget("API rollup groups"));
                        }
                        check_group_memory::<RollupGroupKey, (i64, [u128; 4])>(
                            groups.len() + 1,
                            input.limits.memory_limit_bytes,
                        )?;
                        groups.insert(key, (row.last_bucket_ms, row.totals));
                    }
                }
                continue;
            }
            scan_parquet_part(part_cache, input.dir, target, &columns, deadline, |batch| {
                let bucket_start_col = typed_col::<Int64Array>(batch, "bucket_start_ms")?;
                let upload_col = typed_col::<UInt64Array>(batch, "upload_bytes")?;
                let download_col = typed_col::<UInt64Array>(batch, "download_bytes")?;
                let packets_col = typed_col::<UInt64Array>(batch, "packets")?;
                let flow_count_col = typed_col::<UInt64Array>(batch, "flow_count")?;
                let bucket_ms_col = chart_width
                    .map(|_| typed_col::<Int32Array>(batch, "bucket_ms"))
                    .transpose()?;
                let category_col = projection
                    .application_category
                    .then(|| typed_col::<UInt64Array>(batch, "category_id"))
                    .transpose()?;
                let key_cols = KeyColumns::from_batch(batch, plan.dimension)?;
                let filter_cols = BatchFilterCols::from_batch(batch, filters)?;

                for row in 0..batch.num_rows() {
                    if (row & 1023) == 0 {
                        check_deadline(deadline)?;
                    }
                    let bucket_start_ms = bucket_start_col.value(row);
                    if bucket_start_ms < input.archive_window.from_ms
                        || bucket_start_ms >= input.archive_window.to_ms
                        || (has_dirty && input.dirty_buckets.contains(&bucket_start_ms))
                        || !filter_cols.matches_row(filters, row)
                    {
                        continue;
                    }
                    let (mut key_id, sub_id) = key_cols.get(row);
                    if plan.dimension == Dimension::Domain && unknown_domain_id == Some(key_id) {
                        key_id = 0;
                    }
                    let cat_id = category_col.map_or(0, |col| col.value(row));
                    let chart_start_ms = compute_chart_start_ms(
                        chart_width,
                        bucket_start_ms,
                        bucket_ms_col.map_or(0, |col| col.value(row)),
                        tiers,
                    );
                    let counts = [
                        upload_col.value(row),
                        download_col.value(row),
                        packets_col.value(row),
                        flow_count_col.value(row),
                    ];
                    if !insert_or_update(
                        &mut groups,
                        (key_id, sub_id, cat_id, chart_start_ms),
                        bucket_start_ms,
                        counts,
                    )? {
                        return Err(QueryError::ScanBudget("API rollup groups"));
                    }
                }
                Ok(())
            })?;
        }
    }

    Ok(groups)
}

pub(super) fn execute_rollup(
    part_cache: &std::sync::Mutex<PartCache>,
    plan: QueryPlan,
    group_budget: super::GroupBudget,
    projection: RollupProjection,
    tiers: &[TierSlice],
    input: RustQueryInput<'_>,
    deadline: Instant,
) -> Result<Vec<RollupRow>, QueryError> {
    let groups = collect_rollup_groups(
        part_cache,
        plan,
        projection,
        tiers,
        input,
        None,
        Some(group_budget.max_groups()),
        deadline,
    )?;
    check_deadline(deadline)?;
    let mut rows = Vec::with_capacity(groups.len());
    for ((key_id, sub_id, cat_id, chart_start_ms), (last_bucket_ms, totals)) in groups {
        let [upload_bytes, download_bytes, packets, flow_count] = finalize_u64_counters(totals)?;
        let key = decode_key(plan.dimension, key_id, sub_id)?;
        rows.push(RollupRow {
            traffic: FactRow {
                key,
                upload_bytes,
                download_bytes,
                packets,
                flow_count,
            },
            category: projection
                .application_category
                .then_some(CategoryId(cat_id)),
            last_bucket_ms,
            chart_start_ms,
        });
    }
    Ok(rows)
}

enum PageSortKey<'a> {
    Domain(&'a [u8]),
    IpV4([u8; 4]),
    IpV6([u8; 16]),
}

impl PageSortKey<'_> {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Domain(bytes) => bytes,
            Self::IpV4(bytes) => bytes,
            Self::IpV6(bytes) => bytes,
        }
    }
}

pub(super) fn execute_rollup_page(
    part_cache: &std::sync::Mutex<PartCache>,
    backend: &TrafficEngine,
    plan: QueryPlan,
    projection: RollupProjection,
    tiers: &[TierSlice],
    input: RustQueryInput<'_>,
    deadline: Instant,
) -> Result<(Vec<RollupRow>, u64), QueryError> {
    let unknown_domain_id = (plan.dimension == Dimension::Domain)
        .then(|| backend.dictionary_id(DictionaryKind::Domain, "unknown"))
        .flatten();
    let groups = collect_rollup_groups(
        part_cache,
        plan,
        projection,
        tiers,
        input,
        unknown_domain_id,
        None,
        deadline,
    )?;
    check_deadline(deadline)?;
    let total = groups.len() as u64;

    let mut finalized = Vec::with_capacity(if u64::from(plan.offset) >= total {
        0
    } else {
        groups.len()
    });
    for ((key_id, sub_id, _cat_id, _chart_start_ms), (last_bucket_ms, totals)) in groups {
        let counts = finalize_u64_counters(totals)?;
        if u64::from(plan.offset) < total {
            finalized.push((key_id, sub_id, last_bucket_ms, counts));
        }
    }
    if u64::from(plan.offset) >= total {
        return Ok((Vec::new(), total));
    }

    let kind = match plan.dimension {
        Dimension::Domain => DictionaryKind::Domain,
        Dimension::Destination => DictionaryKind::RemoteIp,
        _ => unreachable!("paged rollup dimension"),
    };

    let mut keyed = Vec::with_capacity(finalized.len());
    for (idx, (key_id, sub_id, last_bucket_ms, counts)) in finalized.into_iter().enumerate() {
        if (idx & 1023) == 0 {
            check_deadline(deadline)?;
        }
        let value = if kind == DictionaryKind::Domain && key_id == 0 {
            "unknown"
        } else {
            backend.resolve(kind, key_id).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing traffic query dictionary reference",
                )
            })?
        };
        let sort_key = match kind {
            DictionaryKind::Domain => PageSortKey::Domain(value.as_bytes()),
            DictionaryKind::RemoteIp => match value
                .parse::<IpAddr>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
            {
                IpAddr::V4(ip) => PageSortKey::IpV4(ip.octets()),
                IpAddr::V6(ip) => PageSortKey::IpV6(ip.octets()),
            },
            _ => unreachable!("paged rollup dictionary"),
        };
        let total_bytes = u128::from(counts[0]) + u128::from(counts[1]);
        keyed.push((
            total_bytes,
            sort_key,
            key_id,
            sub_id,
            last_bucket_ms,
            counts,
        ));
    }

    check_deadline(deadline)?;
    keyed.sort_unstable_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut rows = Vec::with_capacity((plan.limit as usize).min(keyed.len()));
    for (
        _,
        _,
        key_id,
        sub_id,
        last_bucket_ms,
        [upload_bytes, download_bytes, packets, flow_count],
    ) in keyed
        .into_iter()
        .skip(plan.offset as usize)
        .take(plan.limit as usize)
    {
        let key = decode_key(plan.dimension, key_id, sub_id)?;
        rows.push(RollupRow {
            traffic: FactRow {
                key,
                upload_bytes,
                download_bytes,
                packets,
                flow_count,
            },
            category: None,
            last_bucket_ms,
            chart_start_ms: 0,
        });
    }
    Ok((rows, total))
}

pub(super) fn execute_distinct_application_clients(
    part_cache: &std::sync::Mutex<PartCache>,
    input: RustQueryInput<'_>,
    deadline: Instant,
) -> Result<Vec<(ApplicationId, ProtocolId, DeviceId)>, QueryError> {
    check_deadline(deadline)?;
    let mut distinct: HashSet<(u64, u64, u64)> = HashSet::new();

    if let Some(hot_window) = input.hot {
        for (idx, fact) in input.hot_aggregator.facts(hot_window).enumerate() {
            if (idx & 1023) == 0 {
                check_deadline(deadline)?;
            }
            let fact = fact.map_err(|_| io::Error::other("hot aggregate: CounterOverflow"))?;
            if fact.device_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            let triple = (fact.application_id.0, fact.protocol_id.0, fact.device_id.0);
            if !distinct.contains(&triple) {
                check_group_memory::<(u64, u64, u64), ()>(
                    distinct.len() + 1,
                    input.limits.memory_limit_bytes,
                )?;
                distinct.insert(triple);
            }
        }
    }

    if !input.parts.is_empty() {
        let columns = [
            "bucket_start_ms",
            "application_id",
            "protocol_id",
            "device_id",
        ];
        let has_dirty = !input.dirty_buckets.is_empty();
        for target in input.parts {
            scan_parquet_part(part_cache, input.dir, target, &columns, deadline, |batch| {
                let bucket_start_col = typed_col::<Int64Array>(batch, "bucket_start_ms")?;
                let app_col = typed_col::<UInt64Array>(batch, "application_id")?;
                let proto_col = typed_col::<UInt64Array>(batch, "protocol_id")?;
                let device_col = typed_col::<UInt64Array>(batch, "device_id")?;

                for row in 0..batch.num_rows() {
                    if (row & 1023) == 0 {
                        check_deadline(deadline)?;
                    }
                    let bucket_start_ms = bucket_start_col.value(row);
                    if bucket_start_ms < input.archive_window.from_ms
                        || bucket_start_ms >= input.archive_window.to_ms
                        || (has_dirty && input.dirty_buckets.contains(&bucket_start_ms))
                    {
                        continue;
                    }
                    let device_id = device_col.value(row);
                    if device_id == 0 {
                        continue;
                    }
                    let triple = (app_col.value(row), proto_col.value(row), device_id);
                    if !distinct.contains(&triple) {
                        check_group_memory::<(u64, u64, u64), ()>(
                            distinct.len() + 1,
                            input.limits.memory_limit_bytes,
                        )?;
                        distinct.insert(triple);
                    }
                }
                Ok(())
            })?;
        }
    }

    check_deadline(deadline)?;
    let mut result: Vec<_> = distinct
        .into_iter()
        .map(|(app, proto, dev)| (ApplicationId(app), ProtocolId(proto), DeviceId(dev)))
        .collect();
    result.sort_unstable();
    Ok(result)
}
