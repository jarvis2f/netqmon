//! Exclusive event-time layout and immutable Parquet archive.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::aggregate::{FactAddress, HotAggregator};
use crate::fact::TrafficFact;
use crate::manifest::{self, Manifest, PartEntry, Snapshot, VerifiedPartCache};
use crate::seal::seal;
use crate::store::TimeWindow;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Tier {
    Minute,
    Hour,
    Day,
}

impl Tier {
    #[must_use]
    pub const fn bucket_ms(self) -> i32 {
        match self {
            Self::Minute => 60_000,
            Self::Hour => 3_600_000,
            Self::Day => 86_400_000,
        }
    }

    pub(crate) fn floor(self, timestamp: i64) -> i64 {
        timestamp - timestamp.rem_euclid(i64::from(self.bucket_ms()))
    }
}

/// Age limits in days since the event. Minute and hour limits promote whole
/// UTC hours and days respectively. Zero keeps the corresponding hour or day
/// tier indefinitely.
#[derive(Clone, Copy, Debug)]
pub struct TrafficRetention {
    pub minute_days: u32,
    pub hour_days: u32,
    pub day_days: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RoutedTraffic {
    pub tier: Tier,
    pub window: TimeWindow,
    pub facts: Vec<TrafficFact>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_field_names)]
pub(crate) struct TierLayout {
    hot_minute_from: i64,
    minute_from: i64,
    hour_from: i64,
    day_from: i64,
}

impl TierLayout {
    pub(crate) fn cold_minute_enabled() -> bool {
        std::env::var("NETQMON_COLD_MINUTE").as_deref() != Ok("false")
    }

    pub(crate) fn without_cold_minute(self) -> Self {
        Self {
            hot_minute_from: self.minute_from,
            ..self
        }
    }

    pub(crate) fn advance(self, now_ms: u64, policy: TrafficRetention) -> io::Result<Self> {
        if policy.hour_days != 0
            && (policy.minute_days > policy.hour_days
                || (policy.day_days != 0 && policy.hour_days > policy.day_days))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "invalid traffic retention ages",
            ));
        }
        let now = i64::try_from(now_ms)
            .map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?;
        let cutoff = |days| (now - i64::from(Tier::Day.bucket_ms()) * i64::from(days)).max(0);
        let minute_from = self
            .minute_from
            .max(Tier::Hour.floor(cutoff(policy.minute_days)));
        let hour_from = if policy.hour_days == 0 {
            self.hour_from
        } else {
            self.hour_from
                .max(Tier::Day.floor(cutoff(policy.hour_days)))
        };
        let day_from = if policy.day_days == 0 {
            self.day_from
        } else {
            self.day_from
                .max(Tier::Day.floor(cutoff(policy.day_days)).min(hour_from))
        };
        let hot_window_ms = std::env::var("NETQMON_HOT_MINUTE_WINDOW_MS")
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| (3_600_000..=86_400_000).contains(value))
            .unwrap_or(7_200_000);
        let hot_minute_from = if Self::cold_minute_enabled() {
            Tier::Hour
                .floor((now - hot_window_ms).max(0))
                .max(self.hot_minute_from)
                .max(minute_from)
        } else {
            minute_from
        };
        Ok(Self {
            hot_minute_from,
            minute_from,
            hour_from,
            day_from,
        })
    }

    pub(crate) fn owner(self, event_at_ms: i64) -> Option<Tier> {
        match event_at_ms {
            time if time >= self.minute_from => Some(Tier::Minute),
            time if time >= self.hour_from => Some(Tier::Hour),
            time if time >= self.day_from => Some(Tier::Day),
            _ => None,
        }
    }

    pub(crate) fn bucket(self, event_at_ms: i64) -> io::Result<Option<(Tier, i64)>> {
        self.owner(event_at_ms)
            .map(|tier| {
                let start = tier.floor(event_at_ms);
                start
                    .checked_add(i64::from(tier.bucket_ms()))
                    .ok_or_else(|| invalid("traffic bucket end overflows"))?;
                Ok((tier, start))
            })
            .transpose()
    }

    pub(crate) fn minute_from(self) -> i64 {
        self.minute_from
    }
    pub(crate) fn hot_minute_from(self) -> i64 {
        self.hot_minute_from
    }

    pub(crate) fn day_from(self) -> i64 {
        self.day_from
    }

    pub(crate) fn archived(self) -> TimeWindow {
        TimeWindow {
            from_ms: self.day_from,
            to_ms: self.hot_minute_from,
        }
    }

    pub(crate) fn clip(self, tier: Tier, window: TimeWindow) -> Option<TimeWindow> {
        let (from, to) = match tier {
            Tier::Minute => (self.minute_from, i64::MAX),
            Tier::Hour => (self.hour_from, self.minute_from),
            Tier::Day => (self.day_from, self.hour_from),
        };
        let from_ms = window.from_ms.max(from);
        let to_ms = window.to_ms.min(to);
        (from_ms < to_ms).then_some(TimeWindow { from_ms, to_ms })
    }

    fn archive_tier(self, entry: &PartEntry) -> Option<Tier> {
        self.owner(entry.min_bucket_ms).filter(|&tier| {
            self.owner(entry.max_bucket_ms) == Some(tier)
                && tier.floor(entry.min_bucket_ms) == entry.min_bucket_ms
                && tier.floor(entry.max_bucket_ms) == entry.max_bucket_ms
                && (tier != Tier::Minute || entry.max_bucket_ms < self.hot_minute_from)
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct ArchiveState {
    pub layout: TierLayout,
    pub through: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribution_limit: Option<std::num::NonZeroUsize>,
}

impl ArchiveState {
    pub(crate) fn validate(self, entries: &[PartEntry]) -> io::Result<()> {
        let TierLayout {
            minute_from,
            hot_minute_from,
            hour_from,
            day_from,
        } = self.layout;
        if day_from < 0
            || day_from > hour_from
            || hour_from > minute_from
            || hot_minute_from < minute_from
            || Tier::Day.floor(day_from) != day_from
            || Tier::Day.floor(hour_from) != hour_from
            || Tier::Hour.floor(minute_from) != minute_from
            || Tier::Hour.floor(hot_minute_from) != hot_minute_from
            || entries
                .iter()
                .any(|entry| self.layout.archive_tier(entry).is_none())
            || entries
                .windows(2)
                .any(|pair| pair[0].max_bucket_ms >= pair[1].min_bucket_ms)
        {
            return Err(invalid("invalid tier layout or overlapping archive parts"));
        }
        Ok(())
    }
}

pub(crate) struct Archive {
    dir: PathBuf,
    verified_cache: Mutex<VerifiedPartCache>,
    manifest_cache: Mutex<
        Option<(
            crate::manifest::PartFileIdentity,
            Arc<crate::manifest::Manifest>,
        )>,
    >,
}

impl Archive {
    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn open(root: &Path) -> io::Result<(Self, Option<Snapshot>)> {
        let dir = root.join("traffic-archive");
        fs::create_dir_all(&dir)?;
        crate::sync_all(&File::open(root)?)?;
        let archive = Self {
            dir,
            verified_cache: Mutex::new(VerifiedPartCache::default()),
            manifest_cache: Mutex::new(None),
        };
        let snapshot = archive.load_for_write()?;
        Ok((archive, snapshot))
    }

    pub(crate) fn snapshot(&self) -> io::Result<Option<Snapshot>> {
        manifest::load_current_snapshot_cached(
            &self.dir,
            &self.verified_cache,
            &self.manifest_cache,
        )
    }

    #[cfg(test)]
    pub(crate) fn visit_facts(&self, mut visit: impl FnMut(&TrafficFact)) -> io::Result<()> {
        if let Some(snapshot) = self.snapshot()? {
            let state = snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?;
            for entry in snapshot.entries_for_query()? {
                let tier = state
                    .layout
                    .archive_tier(entry)
                    .ok_or_else(|| invalid("invalid archive tier"))?;
                for fact in self.read(entry, tier)? {
                    visit(&fact);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn visit_dict_refs(
        &self,
        mut visit_domain: impl FnMut(u64),
        mut visit_remote_ip: impl FnMut(u64),
    ) -> io::Result<()> {
        if let Some(snapshot) = self.snapshot()? {
            let state = snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?;
            for entry in snapshot.entries_for_query()? {
                if let Some(dict_refs) = &entry.dict_refs {
                    dict_refs.validate()?;
                    for &id in &dict_refs.domain_ids {
                        visit_domain(id);
                    }
                    for &id in &dict_refs.remote_ip_ids {
                        visit_remote_ip(id);
                    }
                } else {
                    let tier = state
                        .layout
                        .archive_tier(entry)
                        .ok_or_else(|| invalid("invalid archive tier"))?;
                    for fact in self.read(entry, tier)? {
                        visit_domain(fact.domain_id.0);
                        visit_remote_ip(fact.remote_ip_id.0);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn query(
        &self,
        snapshot: &Snapshot,
        tier: Tier,
        window: TimeWindow,
    ) -> io::Result<Vec<TrafficFact>> {
        let state = snapshot
            .archive()
            .ok_or_else(|| invalid("archive state is missing"))?;
        let mut selected = Vec::new();
        let entries = snapshot.entries_for_query()?;
        let first = entries.partition_point(|part| part.max_bucket_ms < window.from_ms);
        for part in entries[first..]
            .iter()
            .take_while(|part| part.min_bucket_ms < window.to_ms)
        {
            if state.layout.archive_tier(part) == Some(tier) {
                selected.extend(
                    self.read(part, tier)?.into_iter().filter(|row| {
                        (window.from_ms..window.to_ms).contains(&row.bucket_start_ms)
                    }),
                );
            }
        }
        Ok(selected)
    }

    pub(crate) fn rehydrate_minutes(
        &self,
        snapshot: &Snapshot,
        hot: &mut HotAggregator,
        dirty: &BTreeSet<i64>,
    ) -> io::Result<()> {
        const MAX_REHYDRATED_FACTS: u64 = 131_072;
        let layout = snapshot
            .archive()
            .ok_or_else(|| invalid("archive state is missing"))?
            .layout;
        let parts = snapshot
            .entries_for_query()?
            .iter()
            .filter(|part| layout.archive_tier(part) == Some(Tier::Minute));
        let cold_rows = parts
            .clone()
            .fold(0u64, |rows, part| rows.saturating_add(part.row_count));
        if cold_rows != 0
            && cold_rows.saturating_add(hot.fact_count() as u64) > MAX_REHYDRATED_FACTS
        {
            return Err(invalid(
                "cold minute rehydration exceeds the hot fact budget; keep NETQMON_COLD_MINUTE enabled or reduce minute retention before disabling it",
            ));
        }
        for part in parts {
            for fact in self.read(part, Tier::Minute)? {
                if !dirty.contains(&fact.bucket_start_ms) {
                    hot.apply_fact(&fact)
                        .map_err(|error| invalid(&format!("{error:?}")))?;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn publish(
        &self,
        state: ArchiveState,
        facts: impl Iterator<Item = io::Result<TrafficFact>>,
        dirty: &BTreeSet<i64>,
    ) -> io::Result<()> {
        let snapshot = self.load_for_write()?;
        let generation = next_generation(snapshot.as_ref())?;
        let mut entries = Vec::new();
        if let Some(snapshot) = &snapshot {
            let previous = snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?;
            for part in snapshot.entries_for_query()? {
                if state.layout.archive_tier(part) == previous.layout.archive_tier(part)
                    && dirty
                        .range(part.min_bucket_ms..=part.max_bucket_ms)
                        .next()
                        .is_none()
                {
                    entries.push(part.clone());
                }
            }
        }
        let mut buckets = BTreeMap::<i64, Vec<_>>::new();
        for fact in facts {
            let fact = fact?;
            let start = fact.bucket_start_ms;
            let index = entries.partition_point(|part| part.max_bucket_ms < start);
            if entries
                .get(index)
                .is_none_or(|part| start < part.min_bucket_ms)
            {
                buckets.entry(start).or_default().push(fact);
            }
        }
        for mut rows in buckets.into_values() {
            rows.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
            entries.push(self.seal_part(generation, &rows)?);
        }
        entries.sort_unstable_by_key(|part| part.min_bucket_ms);
        drop(snapshot);
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        manifest::commit_cached(&self.dir, &manifest, &self.verified_cache)?;
        self.reclaim()
    }

    /// Publish changed buckets one destination at a time. Dirty buckets have
    /// complete replacement rows in hot storage. Other archived rows are read
    /// only when their part must be split or their tier changes.
    pub(crate) fn publish_incremental(
        &self,
        state: ArchiveState,
        hot: &HotAggregator,
        dirty: &BTreeSet<i64>,
        stage: impl FnOnce(u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let snapshot = self.load_for_write()?;
        let generation = next_generation(snapshot.as_ref())?;
        let mut entries = Vec::new();
        let mut targets = BTreeSet::new();

        for start in hot.bucket_starts_before(state.layout.hot_minute_from) {
            if let Some((tier, start)) = state.layout.bucket(start)? {
                targets.insert((start, tier));
            }
        }
        if let Some(snapshot) = &snapshot {
            let previous = snapshot
                .archive()
                .ok_or_else(|| invalid("archive state is missing"))?;
            for part in snapshot.entries_for_query()? {
                let tier = previous
                    .layout
                    .archive_tier(part)
                    .expect("validated archive tier");
                if state.layout.archive_tier(part) == Some(tier)
                    && dirty
                        .range(part.min_bucket_ms..=part.max_bucket_ms)
                        .next()
                        .is_none()
                {
                    entries.push(part.clone());
                    continue;
                }
                let mut start = part.min_bucket_ms.max(state.layout.day_from);
                while start <= part.max_bucket_ms && start < state.layout.hot_minute_from {
                    if let Some((tier, start)) = state.layout.bucket(start)? {
                        targets.insert((start, tier));
                    }
                    start += i64::from(tier.bucket_ms());
                }
            }
        }

        let mut source_rows = Vec::<TrafficFact>::new().into_iter().peekable();
        let mut source_index = None;
        let previous = snapshot.as_ref().and_then(Snapshot::archive);
        let source_parts = snapshot
            .as_ref()
            .map(Snapshot::entries_for_query)
            .transpose()?
            .unwrap_or_default();
        for (start, tier) in targets {
            let window = TimeWindow {
                from_ms: start,
                to_ms: start + i64::from(tier.bucket_ms()),
            };
            let mut rows = BTreeMap::new();
            let first = source_parts.partition_point(|part| part.max_bucket_ms < start);
            for (offset, part) in source_parts[first..]
                .iter()
                .take_while(|part| part.min_bucket_ms < window.to_ms)
                .enumerate()
            {
                if part.min_bucket_ms == part.max_bucket_ms && dirty.contains(&part.min_bucket_ms) {
                    continue;
                }
                let index = first + offset;
                if source_index != Some(index) {
                    let source_tier = previous
                        .and_then(|state| state.layout.archive_tier(part))
                        .expect("validated archive tier");
                    let mut facts = self.read(part, source_tier)?;
                    if !facts.is_sorted_by_key(|fact| fact.bucket_start_ms) {
                        facts.sort_unstable_by_key(|fact| fact.bucket_start_ms);
                    }
                    source_rows = facts.into_iter().peekable();
                    source_index = Some(index);
                }
                while source_rows
                    .peek()
                    .is_some_and(|fact| fact.bucket_start_ms < window.to_ms)
                {
                    let fact = source_rows.next().expect("peeked at row");
                    if fact.bucket_start_ms >= start && !dirty.contains(&fact.bucket_start_ms) {
                        roll_up(&mut rows, fact, start, tier)?;
                    }
                }
            }
            for fact in hot.facts(window) {
                roll_up(
                    &mut rows,
                    fact.map_err(|error| invalid(&format!("{error:?}")))?,
                    start,
                    tier,
                )?;
            }
            if !rows.is_empty() {
                let rows = rows.into_values().collect::<Vec<_>>();
                entries.push(self.seal_part(generation, &rows)?);
            }
        }
        entries.sort_unstable_by_key(|part| part.min_bucket_ms);
        drop(snapshot);
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        stage(generation)?;
        manifest.checkpoint = Some(generation);
        manifest::commit_cached(&self.dir, &manifest, &self.verified_cache)
    }

    #[cfg(test)]
    pub(crate) fn compact(&self) -> io::Result<bool> {
        self.compact_with(u64::MAX, |_| Ok(()))
    }

    pub(crate) fn compact_with(
        &self,
        max_bytes: u64,
        reserve: impl FnOnce(u64) -> io::Result<()>,
    ) -> io::Result<bool> {
        let Some(snapshot) = self.load_for_write()? else {
            return Ok(false);
        };
        let state = snapshot
            .archive()
            .ok_or_else(|| invalid("archive state is missing"))?;
        let mut entries = snapshot.entries_for_query()?.to_vec();
        let planned = plan_compaction(state.layout, &entries);
        if planned.is_empty() {
            return Ok(false);
        }
        let (chunks, estimated_bytes) = match select_compaction_chunks(&entries, planned, max_bytes)
        {
            Ok(selected) => selected,
            Err(min_required_bytes) => {
                reserve(min_required_bytes)?;
                return Ok(false);
            }
        };
        reserve(estimated_bytes)?;
        let generation = next_generation(Some(&snapshot))?;
        let checkpoint = snapshot.checkpoint();
        let mut merged = Vec::with_capacity(entries.len());
        let mut cursor = 0;
        let mut facts = Vec::new();
        for chunk in &chunks {
            merged.extend_from_slice(&entries[cursor..chunk.start]);
            facts.clear();
            self.read_into(&entries[chunk.start], chunk.tier, &mut facts)?;
            for part in &entries[chunk.start + 1..chunk.end] {
                self.read_into(part, chunk.tier, &mut facts)?;
            }
            merged.push(self.seal_part(generation, &facts)?);
            cursor = chunk.end;
        }
        merged.extend_from_slice(&entries[cursor..]);
        drop(snapshot);
        entries = merged;
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        manifest.checkpoint = checkpoint;
        if let Err(error) =
            manifest::commit_unpinned_cached(&self.dir, &manifest, &self.verified_cache)
        {
            if error.kind() == ErrorKind::WouldBlock {
                self.load_for_write()?;
            }
            return Err(error);
        }
        self.reclaim()?;
        Ok(true)
    }

    pub(crate) fn reclaim(&self) -> io::Result<()> {
        manifest::reclaim(&self.dir, 1, &[])
    }

    fn seal_part(&self, seq: u64, facts: &[TrafficFact]) -> io::Result<PartEntry> {
        let entry = seal(&self.dir, seq, facts)?;
        self.verified_cache
            .lock()
            .expect("verified cache poisoned")
            .record_sealed(&self.dir, &entry)?;
        Ok(entry)
    }

    #[cfg(test)]
    pub(crate) fn verified_cache(&self) -> &Mutex<VerifiedPartCache> {
        &self.verified_cache
    }

    pub(crate) fn load_for_write(&self) -> io::Result<Option<Snapshot>> {
        let report =
            manifest::load_current_cached(&self.dir, &self.verified_cache, &self.manifest_cache)?;
        let mut unpublished = report.orphan_parts;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if ((name.starts_with("part-") && name.ends_with(".parquet.tmp"))
                || (name.starts_with("manifest-") && name.ends_with(".json.tmp")))
                && entry.file_type()?.is_file()
            {
                unpublished.push(entry.path());
            }
        }
        if !unpublished.is_empty() {
            for path in unpublished {
                fs::remove_file(path)?;
            }
            crate::sync_all(&File::open(&self.dir)?)?;
        }
        Ok(report.snapshot)
    }

    fn read(&self, part: &PartEntry, tier: Tier) -> io::Result<Vec<TrafficFact>> {
        let mut rows = Vec::new();
        self.read_into(part, tier, &mut rows)?;
        Ok(rows)
    }

    fn read_into(
        &self,
        part: &PartEntry,
        tier: Tier,
        rows: &mut Vec<TrafficFact>,
    ) -> io::Result<()> {
        let start = rows.len();
        let result = crate::seal::read_part_into(&self.dir, part, rows).and_then(|()| {
            if rows[start..].iter().any(|row| {
                row.bucket_ms != tier.bucket_ms()
                    || row.bucket_start_ms != tier.floor(row.bucket_start_ms)
            }) {
                rows.truncate(start);
                return Err(invalid("Parquet bucket disagrees with the archive tier"));
            }
            Ok(())
        });
        if let Err(error) = result {
            rows.truncate(start);
            self.verified_cache
                .lock()
                .expect("verified cache poisoned")
                .invalidate_and_verify(&self.dir, part)?;
            return Err(error);
        }
        Ok(())
    }
}

fn roll_up(
    rows: &mut BTreeMap<FactAddress, TrafficFact>,
    mut fact: TrafficFact,
    start: i64,
    tier: Tier,
) -> io::Result<()> {
    use std::collections::btree_map::Entry;

    fact.bucket_start_ms = start;
    fact.bucket_ms = tier.bucket_ms();
    match rows.entry(FactAddress::from(&fact)) {
        Entry::Vacant(entry) => {
            entry.insert(fact);
        }
        Entry::Occupied(mut entry) => {
            let total = entry.get_mut();
            for (counter, delta) in [
                (&mut total.upload_bytes, fact.upload_bytes),
                (&mut total.download_bytes, fact.download_bytes),
                (&mut total.packets, fact.packets),
                (&mut total.flow_count, fact.flow_count),
            ] {
                *counter = counter
                    .checked_add(delta)
                    .ok_or_else(|| invalid("traffic rollup counter overflow"))?;
            }
        }
    }
    Ok(())
}

/// Upper bound of source rows rewritten by one compaction pass.
const MAX_COMPACTED_ROWS_PER_PASS: u64 = 131_072;
/// Conservative Parquet footer/metadata estimate per output part.
const COMPACT_PART_OVERHEAD_BYTES: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CompactChunk {
    start: usize,
    end: usize,
    tier: Tier,
}

/// Estimates the compressed on-disk size of merging `chunk`'s Parquet parts.
///
/// Existing Parquet parts are already compressed on disk; sizing merged output
/// from on-disk `size_bytes` avoids inflating compaction estimates by 10x-30x
/// compared to a fixed per-row byte multiplier.
fn chunk_output_estimate(entries: &[PartEntry], chunk: &CompactChunk) -> u64 {
    entries[chunk.start..chunk.end]
        .iter()
        .fold(COMPACT_PART_OVERHEAD_BYTES, |total, part| {
            total.saturating_add(part.size_bytes)
        })
}

fn chunk_row_count(entries: &[PartEntry], chunk: &CompactChunk) -> u64 {
    entries[chunk.start..chunk.end]
        .iter()
        .fold(0_u64, |total, part| total.saturating_add(part.row_count))
}

/// Finds the first contiguous slice of at least two parts inside `chunk` whose
/// estimated output fits within `max_bytes`. Returns the smallest adjacent-pair
/// estimate if no pair fits.
fn fit_chunk_within_budget(
    entries: &[PartEntry],
    chunk: &CompactChunk,
    max_bytes: u64,
) -> Result<(CompactChunk, u64), u64> {
    let mut min_pair_bytes = u64::MAX;
    let mut start = chunk.start;
    while start + 1 < chunk.end {
        let pair_bytes = COMPACT_PART_OVERHEAD_BYTES
            .saturating_add(entries[start].size_bytes)
            .saturating_add(entries[start + 1].size_bytes);
        if pair_bytes > max_bytes {
            min_pair_bytes = min_pair_bytes.min(pair_bytes);
            start += 1;
            continue;
        }
        let mut bytes = pair_bytes;
        let mut end = start + 2;
        while end < chunk.end {
            let next_bytes = bytes.saturating_add(entries[end].size_bytes);
            if next_bytes > max_bytes {
                break;
            }
            bytes = next_bytes;
            end += 1;
        }
        return Ok((
            CompactChunk {
                start,
                end,
                tier: chunk.tier,
            },
            bytes,
        ));
    }
    Err(min_pair_bytes)
}

/// Selects a bounded subset of planned compaction chunks for one pass so that:
/// - total rewritten rows stay within `MAX_COMPACTED_ROWS_PER_PASS`, and
/// - total estimated output stays within `max_bytes`.
///
/// When the first eligible chunk exceeds `max_bytes`, it shrinks to the longest
/// contiguous sub-range of at least two parts that fits so compaction still
/// makes forward progress instead of deadlocking. Returns `Err(min_bytes)` only
/// when not even two adjacent parts in any planned chunk fit within `max_bytes`.
fn select_compaction_chunks(
    entries: &[PartEntry],
    planned: Vec<CompactChunk>,
    max_bytes: u64,
) -> Result<(Vec<CompactChunk>, u64), u64> {
    let mut selected = Vec::new();
    let mut total_rows = 0_u64;
    let mut total_bytes = 0_u64;
    let mut min_required_bytes = u64::MAX;

    for chunk in planned {
        let rows = chunk_row_count(entries, &chunk);
        let bytes = chunk_output_estimate(entries, &chunk);
        let next_rows = total_rows.saturating_add(rows);
        let next_bytes = total_bytes.saturating_add(bytes);
        if next_rows <= MAX_COMPACTED_ROWS_PER_PASS && next_bytes <= max_bytes {
            selected.push(chunk);
            total_rows = next_rows;
            total_bytes = next_bytes;
            continue;
        }
        if !selected.is_empty() {
            break;
        }
        match fit_chunk_within_budget(entries, &chunk, max_bytes) {
            Ok((fitted, fitted_bytes)) => {
                selected.push(fitted);
                total_bytes = fitted_bytes;
                break;
            }
            Err(min_pair) => {
                min_required_bytes = min_required_bytes.min(min_pair);
            }
        }
    }

    if selected.is_empty() {
        Err(min_required_bytes)
    } else {
        Ok((selected, total_bytes))
    }
}

/// Oldest part a merged chunk may span, per tier.
fn compaction_span_cap(tier: Tier) -> i64 {
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 86_400_000;
    match tier {
        Tier::Minute => 6 * HOUR_MS,
        Tier::Hour => 24 * HOUR_MS,
        Tier::Day => 90 * DAY_MS,
    }
}

fn plan_compaction(layout: TierLayout, entries: &[PartEntry]) -> Vec<CompactChunk> {
    const SMALL_RUN_ROWS: u64 = 8_192;

    let mut chunks = Vec::new();
    let mut index = 0;
    while index < entries.len() {
        let Some(tier) = layout.archive_tier(&entries[index]) else {
            index += 1;
            continue;
        };
        let cap = compaction_span_cap(tier);
        let mut end = index + 1;
        let mut rows = entries[index].row_count;
        let mut closed_in_tier = false;
        while end < entries.len() {
            if layout.archive_tier(&entries[end]) != Some(tier) {
                break;
            }
            if entries[end].min_bucket_ms <= entries[end - 1].max_bucket_ms {
                closed_in_tier = true;
                break;
            }
            let next_span = entries[end]
                .max_bucket_ms
                .saturating_sub(entries[index].min_bucket_ms);
            if next_span > cap {
                closed_in_tier = true;
                break;
            }
            let next_rows = rows.saturating_add(entries[end].row_count);
            if next_rows > MAX_COMPACTED_ROWS_PER_PASS {
                closed_in_tier = true;
                break;
            }
            rows = next_rows;
            end += 1;
        }
        let span = entries[end - 1]
            .max_bucket_ms
            .saturating_sub(entries[index].min_bucket_ms);
        let mergeable =
            end - index >= 2 && (span >= cap || rows <= SMALL_RUN_ROWS || closed_in_tier);
        if mergeable {
            chunks.push(CompactChunk {
                start: index,
                end,
                tier,
            });
        }
        index = end;
    }
    chunks
}

fn next_generation(snapshot: Option<&Snapshot>) -> io::Result<u64> {
    snapshot
        .map_or(Some(1), |snapshot| snapshot.generation().checked_add(1))
        .ok_or_else(|| io::Error::other("archive generation exhausted"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE_MS: i64 = 60_000;
    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 86_400_000;

    fn part(min_bucket_ms: i64, max_bucket_ms: i64, row_count: u64, seq: u64) -> PartEntry {
        PartEntry {
            filename: PartEntry::filename(min_bucket_ms, max_bucket_ms, seq),
            min_bucket_ms,
            max_bucket_ms,
            row_count,
            size_bytes: row_count.saturating_mul(16),
            sha256: "0".repeat(64),
            dict_refs: None,
        }
    }

    #[test]
    fn plan_compaction_merges_fragments_trapped_before_span_capped_part() {
        let now = 31 * DAY_MS;
        let layout = TierLayout::default()
            .advance(
                u64::try_from(now).unwrap(),
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
            )
            .unwrap();
        let base = now - 20 * HOUR_MS;
        let mut entries = Vec::new();
        // Big compacted part spanning 4h (already at row cap).
        entries.push(part(base, base + 4 * HOUR_MS - MINUTE_MS, 131_000, 1));
        // 120 single-minute fragments spanning 2h (~48k rows > SMALL_RUN_ROWS).
        let mid_start = base + 4 * HOUR_MS;
        for offset in 0..120_i64 {
            let bucket = mid_start + offset * MINUTE_MS;
            entries.push(part(bucket, bucket, 400, (offset + 2) as u64));
        }
        // Another big compacted part spanning 4h10m so next_span > 6h before row cap.
        let tail_start = mid_start + 120 * MINUTE_MS;
        entries.push(part(
            tail_start,
            tail_start + 4 * HOUR_MS + 10 * MINUTE_MS,
            130_000,
            200,
        ));

        let chunks = plan_compaction(layout, &entries);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].start, 1);
        assert_eq!(chunks[0].end, 121);
        assert_eq!(chunks[0].tier, Tier::Minute);

        // Once the middle run is merged into one part, a subsequent pass is a no-op.
        let merged = vec![
            entries[0].clone(),
            part(mid_start, mid_start + 119 * MINUTE_MS, 48_000, 201),
            entries[121].clone(),
        ];
        assert!(plan_compaction(layout, &merged).is_empty());
    }

    #[test]
    fn plan_compaction_leaves_open_tail_runs_unmerged_below_cap() {
        let now = 31 * DAY_MS;
        let layout = TierLayout::default()
            .advance(
                u64::try_from(now).unwrap(),
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
            )
            .unwrap();
        // Open trailing run at the newest edge of the Minute tier (2h span, 20k rows).
        let minute_base = now - 6 * HOUR_MS;
        let trailing_minutes = vec![
            part(minute_base, minute_base + HOUR_MS, 10_000, 1),
            part(
                minute_base + HOUR_MS + MINUTE_MS,
                minute_base + 2 * HOUR_MS,
                10_000,
                2,
            ),
        ];
        assert!(plan_compaction(layout, &trailing_minutes).is_empty());

        // Open trailing run at the newest edge of the Hour tier followed by Minute parts
        // must not rewrite every hour before reaching the 24h span cap or row cap.
        let hour_base = layout.minute_from() - 4 * HOUR_MS;
        let tier_boundary = vec![
            part(hour_base, hour_base + HOUR_MS, 15_000, 1),
            part(hour_base + 2 * HOUR_MS, hour_base + 3 * HOUR_MS, 15_000, 2),
            part(
                layout.minute_from(),
                layout.minute_from() + MINUTE_MS,
                500,
                3,
            ),
        ];
        assert!(plan_compaction(layout, &tier_boundary).is_empty());
    }

    fn sized_part(
        min_bucket_ms: i64,
        max_bucket_ms: i64,
        row_count: u64,
        size_bytes: u64,
        seq: u64,
    ) -> PartEntry {
        PartEntry {
            size_bytes,
            ..part(min_bucket_ms, max_bucket_ms, row_count, seq)
        }
    }

    #[test]
    fn select_compaction_chunks_caps_total_rows_per_pass_and_uses_disk_sizes() {
        let now = 31 * DAY_MS;
        let layout = TierLayout::default()
            .advance(
                u64::try_from(now).unwrap(),
                TrafficRetention {
                    minute_days: 30,
                    hour_days: 365,
                    day_days: 0,
                },
            )
            .unwrap();
        // 5 closed chunks x 130_000 rows = 650_000 rows total (would inflate to >330 MiB
        // under rows * 512 B, exceeding the 256 MiB default temp budget), plus a
        // trailing part to close the 5th chunk in the Minute tier.
        let base = now - 35 * HOUR_MS;
        let mut entries = Vec::new();
        for chunk_idx in 0..5_i64 {
            let chunk_start = base + chunk_idx * 5 * HOUR_MS;
            for offset in 0..10_i64 {
                let bucket = chunk_start + offset * MINUTE_MS;
                entries.push(sized_part(
                    bucket,
                    bucket,
                    13_000,
                    200 * 1024,
                    (chunk_idx * 10 + offset + 1) as u64,
                ));
            }
        }
        let tail_bucket = base + 25 * HOUR_MS;
        entries.push(sized_part(tail_bucket, tail_bucket, 13_000, 200 * 1024, 51));
        let planned = plan_compaction(layout, &entries);
        assert_eq!(planned.len(), 5);

        let default_temp_budget = 256 * 1024 * 1024;
        let (selected, estimate) =
            select_compaction_chunks(&entries, planned, default_temp_budget).unwrap();
        assert_eq!(
            selected.len(),
            1,
            "pass must stay within MAX_COMPACTED_ROWS_PER_PASS"
        );
        assert_eq!(selected[0].start, 0);
        assert_eq!(selected[0].end, 10);
        assert_eq!(estimate, 10 * 200 * 1024 + COMPACT_PART_OVERHEAD_BYTES);
    }

    #[test]
    fn select_compaction_chunks_shrinks_oversized_chunk_to_fit_tight_budget() {
        let base = 10 * HOUR_MS;
        let entries: Vec<PartEntry> = (0..6_i64)
            .map(|i| {
                sized_part(
                    base + i * MINUTE_MS,
                    base + i * MINUTE_MS,
                    100,
                    20 * 1024,
                    (i + 1) as u64,
                )
            })
            .collect();
        let planned = vec![CompactChunk {
            start: 0,
            end: 6,
            tier: Tier::Minute,
        }];
        // 80 KiB allows 16 KiB overhead + 3 * 20 KiB = 76 KiB, but not 4 * 20 KiB (96 KiB).
        let (selected, estimate) = select_compaction_chunks(&entries, planned, 80 * 1024).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].start, 0);
        assert_eq!(selected[0].end, 3);
        assert_eq!(estimate, 3 * 20 * 1024 + COMPACT_PART_OVERHEAD_BYTES);
    }

    #[test]
    fn select_compaction_chunks_skips_unmergeable_leading_part_and_merges_tail() {
        let base = 10 * HOUR_MS;
        let entries = vec![
            sized_part(base, base, 500, 100 * 1024, 1),
            sized_part(base + MINUTE_MS, base + MINUTE_MS, 100, 10 * 1024, 2),
            sized_part(
                base + 2 * MINUTE_MS,
                base + 2 * MINUTE_MS,
                100,
                10 * 1024,
                3,
            ),
            sized_part(
                base + 3 * MINUTE_MS,
                base + 3 * MINUTE_MS,
                100,
                10 * 1024,
                4,
            ),
        ];
        let planned = vec![CompactChunk {
            start: 0,
            end: 4,
            tier: Tier::Minute,
        }];
        let (selected, estimate) = select_compaction_chunks(&entries, planned, 60 * 1024).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].start, 1);
        assert_eq!(selected[0].end, 4);
        assert_eq!(estimate, 3 * 10 * 1024 + COMPACT_PART_OVERHEAD_BYTES);
    }

    #[test]
    fn select_compaction_chunks_returns_min_pair_when_budget_too_small() {
        let base = 10 * HOUR_MS;
        let entries = vec![
            sized_part(base, base, 100, 10 * 1024, 1),
            sized_part(base + MINUTE_MS, base + MINUTE_MS, 100, 10 * 1024, 2),
        ];
        let planned = vec![CompactChunk {
            start: 0,
            end: 2,
            tier: Tier::Minute,
        }];
        let err = select_compaction_chunks(&entries, planned, 20 * 1024).unwrap_err();
        assert_eq!(err, 2 * 10 * 1024 + COMPACT_PART_OVERHEAD_BYTES);
    }
}
