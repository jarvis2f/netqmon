//! Offline, read-only access to a trusted immutable checkpoint. Never open a
//! live tree or synthesize an inventory from a copy of uncertain provenance.
//! Inventory verification and dictionary reconstruction run once at open.
//! Window budgets cover additional scan work, including the returned rows.

mod inventory;

use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReaderBuilder as Builder,
};
use serde::Serialize;

use super::{
    BehaviorBasis, BehaviorBudget, BehaviorCompleteness, BehaviorCoverage, BehaviorDetailLoss,
    BehaviorReasonCode as Reason, BehaviorSnapshotReadStats, BehaviorWindow, FeatureInput,
    MINUTE_MS,
};
use crate::FlowAttribution;
use crate::cold::contrib::{ColdContribRow, decode_contrib_row, is_superseded};
use crate::cold::manifest::{ArchiveKind, ColdManifest, ColdPartEntry, ContribArchiveState};
use crate::cold::xxh3::xxh3_64;
use crate::engine::{
    self,
    DictionaryKind::{
        Application, Category, Device, Domain, Gateway, Organization, Protocol, RemoteIp,
    },
    FlowSessionKey, FrozenSession, GatewayId, SessionDetailLossView, TrafficFact,
};
use crate::ingest::FrozenDictionary;
pub use inventory::{ColdEnablement, FrozenFile, FrozenSnapshotInventory, SessionDrops};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "inconsistent frozen snapshot")
}

fn check(condition: bool) -> io::Result<()> {
    if !condition {
        return Err(invalid());
    }
    Ok(())
}

/// No rows may be published on a failed verification.
#[derive(Debug, Serialize)]
pub struct SnapshotInconsistent {
    pub completeness: BehaviorCompleteness,
    pub reason_codes: [Reason; 1],
    #[serde(skip)]
    source: io::Error,
}

impl From<io::Error> for SnapshotInconsistent {
    fn from(source: io::Error) -> Self {
        Self {
            completeness: BehaviorCompleteness::Unavailable,
            reason_codes: [Reason::SnapshotInconsistent],
            source,
        }
    }
}

impl std::fmt::Display for SnapshotInconsistent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unavailable: snapshot_inconsistent")
    }
}

impl std::error::Error for SnapshotInconsistent {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Debug, Default, Serialize)]
pub struct PartReadStats {
    pub seq: u64,
    pub row_groups_read: u64,
    pub rows_decoded: u64,
    pub rows_matched: u64,
    pub compressed_bytes: u64,
    pub decode_us: u64,
    pub read_amplification: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct WindowRead {
    pub coverage: BehaviorCoverage,
    pub stats: BehaviorSnapshotReadStats,
    pub parts_examined: u64,
    pub parts_skipped: u64,
    pub parts: Vec<PartReadStats>,
    pub read_amplification: Option<f64>,
    #[serde(skip)]
    pub records: Vec<FeatureInput>,
}

#[allow(clippy::cast_precision_loss)]
fn ratio(decoded: u64, matched: u64) -> Option<f64> {
    (matched != 0).then(|| decoded as f64 / matched as f64)
}

pub struct FrozenBehaviorReader {
    root: PathBuf,
    inventory: FrozenSnapshotInventory,
    identities: inventory::Identities,
    dict: FrozenDictionary,
    hot: Vec<FrozenSession>,
    contrib: Option<ColdManifest<ContribArchiveState>>,
    retained: i64,
    sessions_retained: Option<i64>,
    loss: SessionDetailLossView,
    drops: SessionDrops,
}

impl FrozenBehaviorReader {
    /// # Errors
    /// Rejects any inconsistent inventory, unsupported cut or failed file check.
    pub fn open(
        root: impl AsRef<Path>,
        inventory: &FrozenSnapshotInventory,
    ) -> Result<Self, SnapshotInconsistent> {
        Ok(inventory::load(
            root.as_ref(),
            inventory.cold,
            Some(inventory),
        )?)
    }

    /// Read all scopes and both byte columns. Group, peer and candidate limits
    /// apply downstream, where those resources are allocated. The cold decode
    /// budget admits whole physical row groups before applying any predicates.
    ///
    /// # Errors
    /// Fails closed on identity conflicts, changed files or Parquet errors.
    pub fn read_window(
        &self,
        window: BehaviorWindow,
        budget: BehaviorBudget,
    ) -> Result<WindowRead, SnapshotInconsistent> {
        let start = Instant::now();
        self.unchanged()?;
        let mut scan = Scan {
            start,
            budget,
            memory: 0,
            scratch: 0,
            result: WindowRead {
                coverage: self.coverage(window),
                stats: BehaviorSnapshotReadStats::default(),
                parts_examined: 0,
                parts_skipped: 0,
                parts: Vec::new(),
                records: Vec::new(),
                read_amplification: None,
            },
        };
        if scan.from() < scan.to()
            && self.read_hot(&mut scan)?
            && let Some(head) = &self.contrib
        {
            for part in &head.entries {
                if !scan.time_left() {
                    break;
                }
                scan.result.parts_examined += 1;
                let (min, max) = part.time_bounds();
                if max < scan.from() || min >= scan.to() {
                    scan.result.parts_skipped += 1;
                    continue;
                }
                if !self.read_part(&mut scan, head, part)? {
                    break;
                }
            }
        }
        self.unchanged()?;
        scan.time_left();
        let mut out = scan.result;
        out.read_amplification = ratio(out.stats.cold_rows_decoded, out.stats.cold_rows_matched);
        out.coverage.scan_partial = !out.stats.budget_hits.is_empty()
            || out.coverage.reason_codes.iter().any(|r| {
                matches!(
                    r,
                    Reason::ParseSessionIdFailed | Reason::MissingDictionaryEntry
                )
            });
        if !out.coverage.reason_codes.is_empty() {
            out.coverage.completeness = BehaviorCompleteness::Partial;
        }
        Ok(out)
    }

    fn coverage(&self, window: BehaviorWindow) -> BehaviorCoverage {
        let to = window.to_ms();
        let from = window.from_ms().max(self.retained).min(to);
        let loss = &self.loss;
        let overlaps = from < to
            && loss.known
            && loss.rows > 0
            && loss
                .first_ms
                .zip(loss.last_ms)
                .is_none_or(|(first, last)| first < to && last >= from);
        let drops = &self.drops;
        let session_history_clipped =
            from < to && self.sessions_retained.is_some_and(|floor| floor > from);
        let unconfirmed = !loss.known
            || loss.since_ms.is_none_or(|since| since < 0 || since > from)
            || self.inventory.session_drops.is_none()
            || session_history_clipped;
        let mut coverage = BehaviorCoverage {
            basis: BehaviorBasis::ContributionMinute,
            requested_from_ms: window.from_ms(),
            requested_to_ms: to,
            effective_from_ms: from,
            effective_to_ms: to,
            retained_from_ms: Some(self.retained),
            retention_clipped: from != window.from_ms(),
            history_unconfirmed: unconfirmed,
            scan_partial: false,
            detail_loss: BehaviorDetailLoss {
                known: loss.known,
                rows: loss.rows,
                bytes: loss.bytes,
                first_ms: loss.first_ms,
                last_ms: loss.last_ms,
                since_ms: loss.since_ms,
                overlaps_window: overlaps,
            },
            completeness: BehaviorCompleteness::Complete,
            reason_codes: BTreeSet::new(),
        };
        if coverage.retention_clipped {
            coverage.reason_codes.insert(Reason::RetentionClipped);
        }
        if unconfirmed {
            coverage.reason_codes.insert(Reason::HistoryUnconfirmed);
        }
        if overlaps {
            coverage.reason_codes.insert(Reason::DetailLossOverlap);
        }
        if from < to
            && drops.dropped_contributions > 0
            && drops
                .first_ms
                .zip(drops.last_ms)
                .is_none_or(|(first, last)| first < to && last >= from)
        {
            coverage.reason_codes.insert(Reason::DroppedContributions);
        }
        coverage
    }

    fn read_hot(&self, scan: &mut Scan) -> io::Result<bool> {
        for session in &self.hot {
            if !scan.time_left() {
                return Ok(false);
            }
            let key = session.fact.key;
            if session.dropped_contributions > 0
                && key.started_at_ms < scan.to().unsigned_abs()
                && session.fact.last_seen_at_ms >= scan.from().unsigned_abs()
            {
                scan.partial(Reason::DroppedContributions);
            }
            for fact in session.minutes() {
                if !scan.admit(1) {
                    return Ok(false);
                }
                scan.result.stats.hot_rows += 1;
                if !scan.contains(fact.bucket_start_ms) {
                    continue;
                }
                let Some(gateway) = self.dict.resolve(Gateway, key.gateway_id.0) else {
                    scan.partial(Reason::MissingDictionaryEntry);
                    continue;
                };
                if !self.emit(scan, key, &fact, engine::session_id_string(&key, gateway))? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn read_part(
        &self,
        scan: &mut Scan,
        head: &ColdManifest<ContribArchiveState>,
        part: &ColdPartEntry,
    ) -> io::Result<bool> {
        if !scan.reserve(2 * size_of::<PartReadStats>() as u64) {
            return Ok(false);
        }
        let mut stats = PartReadStats {
            seq: part.seq,
            ..Default::default()
        };
        let path = self
            .root
            .join(ArchiveKind::Contrib.dir_name())
            .join(&part.filename);
        let started = Instant::now();
        let file = File::open(&path)?;
        let metadata = ArrowReaderMetadata::load(&file, ArrowReaderOptions::default())
            .map_err(io::Error::other)?;
        let mut decode = started.elapsed();
        let mut complete = true;
        'groups: for (index, group) in metadata.metadata().row_groups().iter().enumerate() {
            let rows = u64::try_from(group.num_rows()).map_err(io::Error::other)?;
            let compressed = u64::try_from(group.compressed_size()).map_err(io::Error::other)?;
            let expanded = u64::try_from(group.total_byte_size()).map_err(io::Error::other)?;
            // Account for encoded pages and decoded buffers before allocating.
            scan.scratch = compressed
                .saturating_add(expanded)
                .saturating_add(rows.saturating_mul(384));
            if !scan.admit(rows) || !scan.reserve(0) {
                complete = false;
                break;
            }
            let started = Instant::now();
            let mut batches = Builder::new_with_metadata(file.try_clone()?, metadata.clone())
                .with_row_groups(vec![index])
                .with_batch_size(512)
                .build()
                .map_err(io::Error::other)?;
            decode += started.elapsed();
            stats.row_groups_read += 1;
            stats.compressed_bytes += compressed;
            let before = stats.rows_decoded;
            loop {
                if !scan.time_left() {
                    complete = false;
                    break 'groups;
                }
                let started = Instant::now();
                let batch = batches.next().transpose().map_err(io::Error::other)?;
                decode += started.elapsed();
                let Some(batch) = batch else { break };
                stats.rows_decoded += batch.num_rows() as u64;
                scan.result.stats.cold_rows_decoded += batch.num_rows() as u64;
                for i in 0..batch.num_rows() {
                    if !scan.time_left() {
                        complete = false;
                        break 'groups;
                    }
                    let started = Instant::now();
                    let row = decode_contrib_row(&batch, i)?;
                    decode += started.elapsed();
                    let previous = scan.result.records.len();
                    if !self.cold_row(scan, head, part, row)? {
                        complete = false;
                        break 'groups;
                    }
                    if previous != scan.result.records.len() {
                        stats.rows_matched += 1;
                    }
                }
            }
            check(stats.rows_decoded - before == rows)?;
        }
        scan.scratch = 0;
        stats.decode_us = u64::try_from(decode.as_micros()).unwrap_or(u64::MAX);
        stats.read_amplification = ratio(stats.rows_decoded, stats.rows_matched);
        scan.result.stats.decode_us += stats.decode_us;
        scan.result.stats.cold_row_groups_read += stats.row_groups_read;
        scan.result.stats.cold_rows_matched += stats.rows_matched;
        scan.result.parts.push(stats);
        Ok(complete)
    }

    fn cold_row(
        &self,
        scan: &mut Scan,
        head: &ColdManifest<ContribArchiveState>,
        part: &ColdPartEntry,
        row: ColdContribRow,
    ) -> io::Result<bool> {
        let minute = row.minute_start_ms;
        let (part_min, part_max) = part.time_bounds();
        check(
            row.gateway_id == part.gateway_id
                && minute >= 0
                && minute % MINUTE_MS == 0
                && (part_min..=part_max).contains(&minute)
                && row.hour_bucket_ms() == part.hour_bucket_ms
                && row.min_event_at_ms >= minute
                && row.max_event_at_ms - minute < MINUTE_MS,
        )?;
        if !scan.contains(minute)
            || is_superseded(
                &head.superseded_sessions,
                row.gateway_id,
                part.hour_bucket_ms,
                &row.session_id,
                part.seq,
            )
        {
            return Ok(true);
        }
        let Some((gateway, mut key)) = engine::parse_session_id(&row.session_id) else {
            scan.partial(Reason::ParseSessionIdFailed);
            return Ok(true);
        };
        check(xxh3_64(row.session_id.as_bytes()) == row.session_key_hash)?;
        let Some(id) = self.dict.id(Gateway, gateway) else {
            scan.partial(Reason::MissingDictionaryEntry);
            return Ok(true);
        };
        key.gateway_id = GatewayId(id);
        let fact = engine::frozen_minute(&row)?;
        verify_key(key, &fact)?;
        self.emit(scan, key, &fact, row.session_id)
    }

    fn emit(
        &self,
        scan: &mut Scan,
        key: FlowSessionKey,
        fact: &TrafficFact,
        session_id: String,
    ) -> io::Result<bool> {
        let Some(app) = self.dict.resolve(Application, fact.application_id.0) else {
            scan.partial(Reason::MissingDictionaryEntry);
            return Ok(true);
        };
        let Some(remote) = self.dict.resolve(RemoteIp, fact.remote_ip_id.0) else {
            scan.partial(Reason::MissingDictionaryEntry);
            return Ok(true);
        };
        check(remote == key.remote_ip.to_string())?;
        for (kind, id) in [
            (Device, fact.device_id.0),
            (Category, fact.category_id.0),
            (Organization, fact.organization_id.0),
            (Protocol, fact.protocol_id.0),
            (Domain, fact.domain_id.0),
        ] {
            if id != 0 && self.dict.resolve(kind, id).is_none() {
                scan.partial(Reason::MissingDictionaryEntry);
                return Ok(true);
            }
        }
        if !scan.reserve((2 * size_of::<FeatureInput>() + session_id.capacity()) as u64) {
            return Ok(false);
        }
        scan.result.records.push(FeatureInput {
            window_minute_ms: fact.bucket_start_ms,
            gateway_id: key.gateway_id,
            device_id: fact.device_id,
            scope: fact.scope.into(),
            session_id,
            client_ip: key.client_ip.into(),
            client_port: key.client_port,
            remote_ip: key.remote_ip.into(),
            remote_port: key.remote_port,
            protocol: key.protocol,
            direction: key.direction,
            started_at_ms: key.started_at_ms,
            upload_bytes: fact.upload_bytes,
            download_bytes: fact.download_bytes,
            application_id: fact.application_id,
            is_unknown: !FlowAttribution::known_dimension(app),
        });
        Ok(true)
    }
}

fn verify_key(key: FlowSessionKey, fact: &TrafficFact) -> io::Result<()> {
    check(
        key.gateway_id == fact.gateway_id
            && key.direction == fact.direction
            && key.protocol == fact.protocol
            && key.ip_version == fact.ip_version,
    )
}

struct Scan {
    start: Instant,
    budget: BehaviorBudget,
    memory: u64,
    scratch: u64,
    result: WindowRead,
}

impl Scan {
    fn from(&self) -> i64 {
        self.result.coverage.effective_from_ms
    }
    fn to(&self) -> i64 {
        self.result.coverage.effective_to_ms
    }
    fn contains(&self, minute: i64) -> bool {
        (self.from()..self.to()).contains(&minute)
    }
    fn partial(&mut self, reason: Reason) {
        self.result.coverage.reason_codes.insert(reason);
    }
    fn hit(&mut self, reason: Reason) -> bool {
        self.partial(reason);
        self.result.stats.budget_hits.insert(reason);
        false
    }
    fn time_left(&mut self) -> bool {
        self.start.elapsed() < Duration::from_millis(self.budget.max_wall_time_ms)
            || self.hit(Reason::BudgetTimeExceeded)
    }
    fn admit(&mut self, rows: u64) -> bool {
        let remaining = self
            .budget
            .max_rows
            .saturating_sub(self.result.stats.hot_rows)
            .saturating_sub(self.result.stats.cold_rows_decoded);
        self.time_left() && (remaining >= rows || self.hit(Reason::BudgetRowsExceeded))
    }
    fn reserve(&mut self, bytes: u64) -> bool {
        let next = self.memory.saturating_add(bytes);
        if next.saturating_add(self.scratch) > self.budget.max_memory_bytes {
            return self.hit(Reason::BudgetMemoryExceeded);
        }
        self.memory = next;
        true
    }
}
