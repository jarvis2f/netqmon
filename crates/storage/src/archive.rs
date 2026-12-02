//! V2's exclusive event-time layout and immutable Parquet archive.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::aggregate::{FactAddress, HotAggregator};
use crate::fact::TrafficFact;
use crate::manifest::{self, Manifest, PartEntry, Snapshot};
use crate::seal::{read_part, seal};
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
#[allow(clippy::struct_field_names)] // Each field is the inclusive start of a tier.
pub(crate) struct TierLayout {
    minute_from: i64,
    hour_from: i64,
    day_from: i64,
}

impl TierLayout {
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
        Ok(Self {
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

    pub(crate) fn day_from(self) -> i64 {
        self.day_from
    }

    pub(crate) fn archived(self) -> TimeWindow {
        TimeWindow {
            from_ms: self.day_from,
            to_ms: self.minute_from,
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
            tier != Tier::Minute
                && self.owner(entry.max_bucket_ms) == Some(tier)
                && tier.floor(entry.min_bucket_ms) == entry.min_bucket_ms
                && tier.floor(entry.max_bucket_ms) == entry.max_bucket_ms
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
            hour_from,
            day_from,
        } = self.layout;
        if day_from < 0
            || day_from > hour_from
            || hour_from > minute_from
            || Tier::Day.floor(day_from) != day_from
            || Tier::Day.floor(hour_from) != hour_from
            || Tier::Hour.floor(minute_from) != minute_from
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
}

impl Archive {
    pub(crate) fn directory(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn open(root: &Path) -> io::Result<(Self, Option<Snapshot>)> {
        let dir = root.join("traffic-archive");
        fs::create_dir_all(&dir)?;
        File::open(root)?.sync_all()?;
        let archive = Self { dir };
        let snapshot = archive.load_for_write()?;
        Ok((archive, snapshot))
    }

    pub(crate) fn snapshot(&self) -> io::Result<Option<Snapshot>> {
        Ok(manifest::load_current(&self.dir)?.snapshot)
    }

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
            // Stable order across replay of the same journal prefix.
            rows.sort_unstable_by_key(|fact| crate::aggregate::FactAddress::from(fact));
            entries.push(seal(&self.dir, generation, &rows)?);
        }
        entries.sort_unstable_by_key(|part| part.min_bucket_ms);
        drop(snapshot);
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        manifest::commit(&self.dir, &manifest)?;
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

        for start in hot.bucket_starts_before(state.layout.minute_from) {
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
                while start <= part.max_bucket_ms {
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
                entries.push(seal(&self.dir, generation, &rows)?);
            }
        }
        entries.sort_unstable_by_key(|part| part.min_bucket_ms);
        drop(snapshot);
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        stage(generation)?;
        manifest.checkpoint = Some(generation);
        manifest::commit(&self.dir, &manifest)
    }

    pub(crate) fn compact(&self) -> io::Result<bool> {
        const MAX_COMPACTED_ROWS: u64 = 131_072;
        let Some(snapshot) = self.load_for_write()? else {
            return Ok(false);
        };
        let state = snapshot
            .archive()
            .ok_or_else(|| invalid("archive state is missing"))?;
        let mut entries = snapshot.entries_for_query()?.to_vec();
        let pair = entries.windows(2).enumerate().find_map(|(index, pair)| {
            let tier = state.layout.archive_tier(&pair[0])?;
            (state.layout.archive_tier(&pair[1]) == Some(tier)
                && pair[0].max_bucket_ms + i64::from(tier.bucket_ms()) == pair[1].min_bucket_ms
                && pair[0].row_count.saturating_add(pair[1].row_count) <= MAX_COMPACTED_ROWS)
                .then_some((index, tier))
        });
        let Some((index, tier)) = pair else {
            return Ok(false);
        };
        let generation = next_generation(Some(&snapshot))?;
        let mut rows = self.read(&entries[index], tier)?;
        rows.extend(self.read(&entries[index + 1], tier)?);
        let replacement = seal(&self.dir, generation, &rows)?;
        let checkpoint = snapshot.checkpoint();
        drop(snapshot);
        entries.splice(index..index + 2, [replacement]);
        let mut manifest = Manifest::new(generation, entries);
        manifest.archive = Some(state);
        manifest.checkpoint = checkpoint;
        if let Err(error) = manifest::commit_unpinned(&self.dir, &manifest) {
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

    fn load_for_write(&self) -> io::Result<Option<Snapshot>> {
        // The backend writer lock serializes all staging, so no other writer
        // can still be preparing an unreferenced part.
        let report = manifest::load_current(&self.dir)?;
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
            File::open(&self.dir)?.sync_all()?;
        }
        Ok(report.snapshot)
    }

    fn read(&self, part: &PartEntry, tier: Tier) -> io::Result<Vec<TrafficFact>> {
        let rows = read_part(&self.dir, part)?;
        if rows.iter().any(|row| {
            row.bucket_ms != tier.bucket_ms()
                || row.bucket_start_ms != tier.floor(row.bucket_start_ms)
        }) {
            return Err(invalid("Parquet bucket disagrees with the archive tier"));
        }
        Ok(rows)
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

fn next_generation(snapshot: Option<&Snapshot>) -> io::Result<u64> {
    snapshot
        .map_or(Some(1), |snapshot| snapshot.generation().checked_add(1))
        .ok_or_else(|| io::Error::other("archive generation exhausted"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}
