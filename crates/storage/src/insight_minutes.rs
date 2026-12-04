//! Bounded, in-memory minute aggregates for Insights.
//!
//! Dimensions are compact dictionary IDs (and IP values), so rows do not own
//! per-flow strings. This module is intentionally independent of projection
//! persistence; the next phase wires it into ingest and checkpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use crate::fact::DeviceId;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};

const MINUTE_MS: i64 = 60_000;
pub const MAX_INSIGHT_RETENTION_MS: i64 = 24 * 60 * 60 * 1_000;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct InsightKey {
    pub client_ip: IpAddr,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub transport: u8,
    pub device: DeviceId,
    pub application: u32,
    pub category: u32,
    pub protocol: u32,
    pub domain: u32,
    pub organization: u32,
    /// Stable role code; zero means unknown.
    pub traffic_role: u8,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct InsightCounts {
    pub upload: i64,
    pub download: i64,
    pub packets: i64,
    pub flows: i64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InsightDelta {
    pub upload: i64,
    pub download: i64,
    pub packets: i64,
    pub flows: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContributionMeta {
    #[serde(default)]
    pub traffic_role: u8,
    #[serde(default)]
    pub transport: u8,
    #[serde(default = "default_true")]
    pub insight_tracked: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for ContributionMeta {
    fn default() -> Self {
        Self {
            traffic_role: 0,
            transport: 0,
            insight_tracked: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EvictionCounts {
    pub buckets: usize,
    pub rows: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InsightStats {
    pub buckets: usize,
    pub rows: usize,
    pub estimated_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InsightError {
    InvalidWindow,
    NegativeTimestamp,
    Overflow,
    Underflow,
    ZeroCapacity,
    TooOld,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InsightMinutes {
    #[serde(with = "bucket_serde")]
    buckets: BTreeMap<i64, HashMap<InsightKey, InsightCounts>>,
    max_buckets: usize,
    max_keys_per_bucket: usize,
    /// Total rows across all buckets. Kept explicit so the global budget does
    /// not rescan every bucket on each insert.
    #[serde(default)]
    total_rows: usize,
    /// Global row budget across all minutes. Per-minute keys times 1440
    /// minutes allows millions of rows, which is far beyond the controller
    /// memory budget on real traffic.
    #[serde(default = "default_max_rows")]
    max_rows: usize,
    #[serde(default)]
    evicted_buckets: u64,
    #[serde(default)]
    evicted_rows: u64,
    #[serde(default)]
    capacity_evicted_buckets: u64,
    #[serde(default)]
    capacity_evicted_rows: u64,
    #[serde(default)]
    retained_from_minute: Option<i64>,
    #[serde(default)]
    capacity_evicted_row_minutes: BTreeSet<i64>,
    #[serde(default)]
    skipped_corrections: u64,
    #[serde(default)]
    protocol_first_seen: BTreeMap<u32, u64>,
}

mod bucket_serde {
    use super::*;
    use serde::{
        Deserializer, Serializer,
        de::{SeqAccess, Visitor},
    };

    struct BucketRows<'a>(&'a HashMap<InsightKey, InsightCounts>);
    impl Serialize for BucketRows<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(None)?;
            for (key, counts) in self.0 {
                seq.serialize_element(&(*key, *counts))?;
            }
            seq.end()
        }
    }

    struct MinutesRows<'a>(&'a BTreeMap<i64, HashMap<InsightKey, InsightCounts>>);
    impl Serialize for MinutesRows<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
            for (minute, rows) in self.0 {
                seq.serialize_element(&(*minute, BucketRows(rows)))?;
            }
            seq.end()
        }
    }

    pub fn serialize<S: Serializer>(
        value: &BTreeMap<i64, HashMap<InsightKey, InsightCounts>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        MinutesRows(value).serialize(serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<i64, HashMap<InsightKey, InsightCounts>>, D::Error> {
        struct MinutesVisitor;
        impl<'de> Visitor<'de> for MinutesVisitor {
            type Value = BTreeMap<i64, HashMap<InsightKey, InsightCounts>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("minute buckets")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut buckets = BTreeMap::new();
                while let Some((minute, rows)) =
                    seq.next_element::<(i64, Vec<(InsightKey, InsightCounts)>)>()?
                {
                    buckets.insert(minute, rows.into_iter().collect());
                }
                Ok(buckets)
            }
        }
        deserializer.deserialize_seq(MinutesVisitor)
    }
}

const DEFAULT_MAX_ROWS: usize = 262_144;
const MAX_ROWS_ENV: &str = "NETQMON_INSIGHT_MAX_ROWS";

fn default_max_rows() -> usize {
    DEFAULT_MAX_ROWS
}

fn configured_max_rows() -> usize {
    std::env::var(MAX_ROWS_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|rows| *rows > 0)
        .unwrap_or(DEFAULT_MAX_ROWS)
}

impl InsightMinutes {
    pub const DEFAULT_MAX_BUCKETS: usize = 24 * 60;
    pub const DEFAULT_MAX_KEYS_PER_BUCKET: usize = 4096;

    pub fn bounded_default() -> Self {
        Self::new_with_max_rows(
            Self::DEFAULT_MAX_BUCKETS,
            Self::DEFAULT_MAX_KEYS_PER_BUCKET,
            configured_max_rows(),
        )
        .expect("nonzero InsightMinutes defaults")
    }

    pub fn empty() -> Self {
        Self {
            buckets: BTreeMap::new(),
            max_buckets: Self::DEFAULT_MAX_BUCKETS,
            max_keys_per_bucket: Self::DEFAULT_MAX_KEYS_PER_BUCKET,
            total_rows: 0,
            max_rows: configured_max_rows(),
            evicted_buckets: 0,
            evicted_rows: 0,
            capacity_evicted_buckets: 0,
            capacity_evicted_rows: 0,
            retained_from_minute: None,
            capacity_evicted_row_minutes: BTreeSet::new(),
            skipped_corrections: 0,
            protocol_first_seen: BTreeMap::new(),
        }
    }

    pub fn rows(&self) -> impl Iterator<Item = (i64, &InsightKey, &InsightCounts)> {
        self.buckets
            .iter()
            .flat_map(|(m, rows)| rows.iter().map(move |(k, v)| (*m, k, v)))
    }

    pub fn total_counts(&self) -> InsightCounts {
        self.rows()
            .fold(InsightCounts::default(), |mut total, (_, _, c)| {
                total.upload += c.upload;
                total.download += c.download;
                total.packets += c.packets;
                total.flows += c.flows;
                total
            })
    }

    pub fn new(max_buckets: usize, max_keys_per_bucket: usize) -> Result<Self, InsightError> {
        Self::new_with_max_rows(max_buckets, max_keys_per_bucket, DEFAULT_MAX_ROWS)
    }

    pub fn new_with_max_rows(
        max_buckets: usize,
        max_keys_per_bucket: usize,
        max_rows: usize,
    ) -> Result<Self, InsightError> {
        if max_buckets == 0 || max_keys_per_bucket == 0 || max_rows == 0 {
            return Err(InsightError::ZeroCapacity);
        }
        Ok(Self {
            buckets: BTreeMap::new(),
            max_buckets,
            max_keys_per_bucket,
            total_rows: 0,
            max_rows,
            evicted_buckets: 0,
            evicted_rows: 0,
            capacity_evicted_buckets: 0,
            capacity_evicted_rows: 0,
            retained_from_minute: None,
            capacity_evicted_row_minutes: BTreeSet::new(),
            skipped_corrections: 0,
            protocol_first_seen: BTreeMap::new(),
        })
    }

    pub fn evicted_buckets(&self) -> u64 {
        self.evicted_buckets
    }
    pub fn evicted_rows(&self) -> u64 {
        self.evicted_rows
    }
    pub fn capacity_evicted_buckets(&self) -> u64 {
        self.capacity_evicted_buckets
    }
    pub fn capacity_evicted_rows(&self) -> u64 {
        self.capacity_evicted_rows
    }
    pub fn retained_from_minute(&self) -> Option<i64> {
        self.retained_from_minute
    }
    pub fn skipped_corrections(&self) -> u64 {
        self.skipped_corrections
    }
    pub fn protocol_first_seen(&self, protocol: u32) -> Option<u64> {
        self.protocol_first_seen.get(&protocol).copied()
    }

    /// Reports whether the half-open `[from_ms, to_ms)` query window lost data
    /// due to history trimming (`retained_from_minute`) or in-window capacity row eviction.
    #[must_use]
    pub fn truncated(&self, from_ms: i64, to_ms: i64) -> bool {
        if from_ms < 0 || to_ms <= from_ms {
            return false;
        }
        if self
            .retained_from_minute
            .is_some_and(|cut| from_ms < cut.saturating_mul(MINUTE_MS))
        {
            return true;
        }
        let start = from_ms / MINUTE_MS;
        let end = (to_ms - 1) / MINUTE_MS + 1;
        self.capacity_evicted_row_minutes
            .range(start..end)
            .next()
            .is_some()
    }

    fn record_protocol_first_seen(&mut self, protocol: u32, at: u64) {
        // Protocol zero is unknown and is not meaningful for first-seen insights.
        if protocol != 0 {
            self.protocol_first_seen
                .entry(protocol)
                .and_modify(|first| *first = (*first).min(at))
                .or_insert(at);
        }
    }

    fn advance_retained_from(&mut self, next_retained_minute: i64) {
        let updated = self
            .retained_from_minute
            .map_or(next_retained_minute, |prev| prev.max(next_retained_minute));
        self.retained_from_minute = Some(updated);
        self.capacity_evicted_row_minutes
            .retain(|&minute| minute >= updated);
    }

    /// Moves a contribution between attribution keys atomically. A correction
    /// older than retained history, with a missing source row, or blocked by
    /// destination capacity leaves the existing counts untouched and is counted.
    pub fn reassign(
        &mut self,
        old_key: InsightKey,
        new_key: InsightKey,
        delta: InsightDelta,
        event_at_ms: i64,
        observed_at_ms: i64,
    ) -> bool {
        if event_at_ms < 0
            || observed_at_ms.saturating_sub(event_at_ms) > MAX_INSIGHT_RETENTION_MS
            || delta.upload < 0
            || delta.download < 0
            || delta.packets < 0
            || delta.flows < 0
        {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        }
        if old_key == new_key {
            return true;
        }
        self.ensure_total_rows();
        let minute = event_at_ms / MINUTE_MS;
        let Some(rows) = self.buckets.get(&minute) else {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        };
        let Some(old_current) = rows.get(&old_key) else {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        };
        let Some(old_next) = checked_adjust(*old_current, delta, false) else {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        };
        let old_becomes_empty = is_zero_counts(&old_next);
        let new_existing = rows.get(&new_key);
        let projected_len =
            rows.len() - usize::from(old_becomes_empty) + usize::from(new_existing.is_none());
        if projected_len > self.max_keys_per_bucket {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        }
        let new_base = new_existing.copied().unwrap_or_default();
        let Some(new_next) = checked_adjust(new_base, delta, true) else {
            self.skipped_corrections = self.skipped_corrections.saturating_add(1);
            return false;
        };

        // All read-only checks succeeded; mutate the minute bucket in place without cloning.
        let at = event_at_ms.cast_unsigned();
        let rows = self
            .buckets
            .get_mut(&minute)
            .expect("minute bucket verified present");
        if old_becomes_empty {
            rows.remove(&old_key);
            self.total_rows = self.total_rows.saturating_sub(1);
        } else if let Some(old_counts) = rows.get_mut(&old_key) {
            apply_validated_counts(old_counts, old_next, at);
        }
        if is_zero_counts(&new_next) {
            if rows.remove(&new_key).is_some() {
                self.total_rows = self.total_rows.saturating_sub(1);
            }
        } else {
            let was_present = rows.contains_key(&new_key);
            let new_counts = rows.entry(new_key).or_default();
            apply_validated_counts(new_counts, new_next, at);
            if !was_present {
                self.total_rows = self.total_rows.saturating_add(1);
            }
        }
        if rows.is_empty() {
            self.buckets.remove(&minute);
        }
        self.record_protocol_first_seen(new_key.protocol, at);
        self.enforce_row_budget();
        true
    }

    /// Applies a signed correction to the event's minute. All validations run
    /// before any mutation so errors leave buckets, first-seen, and eviction state untouched.
    pub fn record(
        &mut self,
        key: InsightKey,
        delta: InsightDelta,
        event_at_ms: i64,
    ) -> Result<EvictionCounts, InsightError> {
        if self.max_buckets == 0 || self.max_keys_per_bucket == 0 {
            return Err(InsightError::ZeroCapacity);
        }
        if event_at_ms < 0 {
            return Err(InsightError::NegativeTimestamp);
        }
        let minute = event_at_ms / MINUTE_MS;
        let existing_bucket = self.buckets.get(&minute);
        if existing_bucket.is_none()
            && self.buckets.len() >= self.max_buckets
            && self
                .buckets
                .first_key_value()
                .is_some_and(|(&oldest, _)| minute < oldest)
        {
            return Err(InsightError::TooOld);
        }
        let current = existing_bucket
            .and_then(|bucket| bucket.get(&key))
            .copied()
            .unwrap_or_default();
        let next_counts = checked_add_signed(current, delta)?;

        let at = event_at_ms.cast_unsigned();
        self.record_protocol_first_seen(key.protocol, at);
        self.ensure_total_rows();

        let mut evicted = EvictionCounts::default();
        let mut capacity_evicted_buckets = 0u64;
        if !self.buckets.contains_key(&minute) && self.buckets.len() >= self.max_buckets {
            if let Some((evicted_minute, rows)) = self.buckets.pop_first() {
                evicted.buckets = 1;
                evicted.rows = rows.len();
                self.total_rows = self.total_rows.saturating_sub(rows.len());
                capacity_evicted_buckets = 1;
                self.advance_retained_from(evicted_minute.saturating_add(1));
            }
        }
        let max_keys = self.max_keys_per_bucket;
        let bucket = self.buckets.entry(minute).or_default();
        let is_new_key = !bucket.contains_key(&key);
        let mut row_evicted = false;
        if is_new_key && bucket.len() >= max_keys {
            if let Some(victim) = select_eviction_victim(bucket) {
                bucket.remove(&victim);
                self.total_rows = self.total_rows.saturating_sub(1);
                evicted.rows += 1;
                row_evicted = true;
            }
        }
        if row_evicted {
            self.capacity_evicted_row_minutes.insert(minute);
        }
        let was_present = bucket.contains_key(&key);
        let counts = bucket.entry(key).or_default();
        apply_validated_counts(counts, next_counts, at);
        if !was_present {
            self.total_rows = self.total_rows.saturating_add(1);
        }
        self.enforce_row_budget();

        let evicted_rows_u64 = u64::try_from(evicted.rows).unwrap_or(u64::MAX);
        self.evicted_buckets = self
            .evicted_buckets
            .saturating_add(capacity_evicted_buckets);
        self.evicted_rows = self.evicted_rows.saturating_add(evicted_rows_u64);
        self.capacity_evicted_buckets = self
            .capacity_evicted_buckets
            .saturating_add(capacity_evicted_buckets);
        self.capacity_evicted_rows = self.capacity_evicted_rows.saturating_add(evicted_rows_u64);
        Ok(evicted)
    }

    /// Iterates rows whose minute intersects the half-open [from_ms, to_ms) window.
    pub fn query(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<impl Iterator<Item = (i64, &InsightKey, &InsightCounts)>, InsightError> {
        if from_ms < 0 || to_ms < from_ms {
            return Err(InsightError::InvalidWindow);
        }
        let start = from_ms / MINUTE_MS;
        let end = to_ms.saturating_add(MINUTE_MS - 1) / MINUTE_MS;
        Ok(self
            .buckets
            .range(start..end)
            .flat_map(|(m, rows)| rows.iter().map(move |(k, v)| (*m, k, v)))
            .filter(move |(m, _, _)| m * MINUTE_MS < to_ms && (m + 1) * MINUTE_MS > from_ms))
    }

    pub fn evict_before(&mut self, cutoff_ms: i64) -> EvictionCounts {
        let cutoff = cutoff_ms.max(0) / MINUTE_MS;
        let keys: Vec<_> = self.buckets.range(..cutoff).map(|(m, _)| *m).collect();
        let mut result = EvictionCounts::default();
        for minute in keys {
            if let Some(rows) = self.buckets.remove(&minute) {
                result.buckets += 1;
                result.rows += rows.len();
                self.total_rows = self.total_rows.saturating_sub(rows.len());
                self.advance_retained_from(minute.saturating_add(1));
            }
        }
        self.evicted_buckets = self
            .evicted_buckets
            .saturating_add(u64::try_from(result.buckets).unwrap_or(u64::MAX));
        self.evicted_rows = self
            .evicted_rows
            .saturating_add(u64::try_from(result.rows).unwrap_or(u64::MAX));
        result
    }

    fn ensure_total_rows(&mut self) {
        if self.total_rows == 0 && !self.buckets.is_empty() {
            self.total_rows = self.buckets.values().map(HashMap::len).sum();
        }
    }

    /// Drops the oldest whole minutes until the global row budget is met.
    /// Whole-minute eviction keeps the retained window contiguous, so a
    /// shortened window still reports `truncated` accurately.
    fn enforce_row_budget(&mut self) {
        while self.total_rows > self.max_rows {
            let Some((minute, rows)) = self.buckets.pop_first() else {
                self.total_rows = 0;
                return;
            };
            let removed = rows.len();
            self.total_rows = self.total_rows.saturating_sub(removed);
            self.advance_retained_from(minute.saturating_add(1));
            self.capacity_evicted_buckets = self.capacity_evicted_buckets.saturating_add(1);
            self.capacity_evicted_rows = self
                .capacity_evicted_rows
                .saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
            self.evicted_buckets = self.evicted_buckets.saturating_add(1);
            self.evicted_rows = self
                .evicted_rows
                .saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
            self.capacity_evicted_row_minutes.insert(minute);
        }
    }

    pub fn stats(&self) -> InsightStats {
        let rows = if self.total_rows == 0 && self.buckets.is_empty() {
            0
        } else {
            self.buckets.values().map(HashMap::len).sum()
        };
        InsightStats {
            buckets: self.buckets.len(),
            rows,
            estimated_bytes: self.buckets.len() * 64
                + rows
                    * (std::mem::size_of::<InsightKey>()
                        + std::mem::size_of::<InsightCounts>()
                        + 48),
        }
    }
}

/// Selects a deterministic victim when a minute bucket hits `max_keys_per_bucket`.
/// Ordering by `(last_seen_ms, upload + download, *key)` avoids `HashMap`'s random
/// per-process `RandomState` iteration order so journal replay and checkpoint restore
/// evict the exact same row, using total-ordered `InsightKey` as a unique tie-breaker.
fn select_eviction_victim(bucket: &HashMap<InsightKey, InsightCounts>) -> Option<InsightKey> {
    bucket
        .iter()
        .min_by_key(|(key, counts)| {
            (
                counts.last_seen_ms,
                counts.upload.saturating_add(counts.download),
                **key,
            )
        })
        .map(|(key, _)| *key)
}

fn checked_add_signed(
    current: InsightCounts,
    delta: InsightDelta,
) -> Result<InsightCounts, InsightError> {
    let next = [
        current.upload.checked_add(delta.upload),
        current.download.checked_add(delta.download),
        current.packets.checked_add(delta.packets),
        current.flows.checked_add(delta.flows),
    ];
    let [Some(upload), Some(download), Some(packets), Some(flows)] = next else {
        return Err(InsightError::Overflow);
    };
    if upload < 0 || download < 0 || packets < 0 || flows < 0 {
        return Err(InsightError::Underflow);
    }
    Ok(InsightCounts {
        upload,
        download,
        packets,
        flows,
        first_seen_ms: current.first_seen_ms,
        last_seen_ms: current.last_seen_ms,
    })
}

fn checked_adjust(
    current: InsightCounts,
    delta: InsightDelta,
    credit: bool,
) -> Option<InsightCounts> {
    if credit {
        checked_add_signed(current, delta).ok()
    } else {
        let upload = current.upload.checked_sub(delta.upload)?;
        let download = current.download.checked_sub(delta.download)?;
        let packets = current.packets.checked_sub(delta.packets)?;
        let flows = current.flows.checked_sub(delta.flows)?;
        if upload < 0 || download < 0 || packets < 0 || flows < 0 {
            return None;
        }
        Some(InsightCounts {
            upload,
            download,
            packets,
            flows,
            first_seen_ms: current.first_seen_ms,
            last_seen_ms: current.last_seen_ms,
        })
    }
}

fn is_zero_counts(counts: &InsightCounts) -> bool {
    counts.upload == 0 && counts.download == 0 && counts.packets == 0 && counts.flows == 0
}

fn apply_validated_counts(target: &mut InsightCounts, next: InsightCounts, at: u64) {
    target.upload = next.upload;
    target.download = next.download;
    target.packets = next.packets;
    target.flows = next.flows;
    if target.first_seen_ms == 0 || at < target.first_seen_ms {
        target.first_seen_ms = at;
    }
    target.last_seen_ms = target.last_seen_ms.max(at);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(id: u32) -> InsightKey {
        InsightKey {
            client_ip: "192.0.2.1".parse().unwrap(),
            remote_ip: "198.51.100.1".parse().unwrap(),
            remote_port: 443,
            transport: 6,
            device: DeviceId(1),
            application: id,
            category: 0,
            protocol: 0,
            domain: 0,
            organization: 0,
            traffic_role: 0,
        }
    }
    fn d(upload: i64) -> InsightDelta {
        InsightDelta {
            upload,
            flows: if upload == 0 { 0 } else { 1 },
            ..Default::default()
        }
    }
    #[test]
    fn total_row_budget_evicts_oldest_minutes_and_keeps_recent_data() {
        let mut s = InsightMinutes::new_with_max_rows(1440, 4096, 100).unwrap();
        for id in 0..60 {
            s.record(key(id), d(1), 30_000).unwrap();
        }
        for id in 0..60 {
            s.record(key(id), d(1), 90_000).unwrap();
        }
        assert!(
            s.stats().rows <= 100,
            "row budget exceeded: {}",
            s.stats().rows
        );
        assert_eq!(s.query(0, 60_000).unwrap().count(), 0);
        assert_eq!(s.query(60_000, 120_000).unwrap().count(), 60);

        // The explicit counter survives a snapshot roundtrip and keeps enforcing.
        let json = serde_json::to_string(&s).unwrap();
        let mut restored: InsightMinutes = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.stats().rows, s.stats().rows);
        for id in 0..100 {
            restored.record(key(id), d(1), 150_000).unwrap();
        }
        assert!(restored.stats().rows <= 100, "{}", restored.stats().rows);
    }

    #[test]
    fn half_open_and_minute_boundaries() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        s.record(key(1), d(2), 59_999).unwrap();
        s.record(key(1), d(3), 60_000).unwrap();
        assert_eq!(
            s.query(0, 60_000)
                .unwrap()
                .map(|(_, _, c)| c.upload)
                .sum::<i64>(),
            2
        );
        assert_eq!(
            s.query(60_000, 120_000)
                .unwrap()
                .map(|(_, _, c)| c.upload)
                .sum::<i64>(),
            3
        );
    }
    #[test]
    fn late_and_out_of_order_keeps_extrema() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        s.record(key(1), d(1), 90_000).unwrap();
        s.record(key(1), d(1), 61_000).unwrap();
        assert_eq!(
            s.query(60_000, 120_000)
                .unwrap()
                .next()
                .unwrap()
                .2
                .first_seen_ms,
            61_000
        );
    }
    #[test]
    fn attribution_corrections_conserve_totals() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        s.record(key(1), d(10), 1).unwrap();
        s.record(key(1), d(-10), 1).unwrap();
        s.record(key(2), d(10), 1).unwrap();
        s.record(key(2), d(-10), 1).unwrap();
        s.record(key(3), d(10), 1).unwrap();
        assert_eq!(s.stats().rows, 3);
        assert_eq!(
            s.query(0, 60_000)
                .unwrap()
                .map(|(_, _, c)| c.upload)
                .sum::<i64>(),
            10
        );
    }
    #[test]
    fn eviction_and_capacity_are_bounded() {
        let mut s = InsightMinutes::new(2, 1).unwrap();
        s.record(key(1), d(1), 0).unwrap();
        s.record(key(2), d(1), 0).unwrap();
        assert_eq!(s.stats().rows, 1);
        s.record(key(1), d(1), 60_000).unwrap();
        s.record(key(1), d(1), 120_000).unwrap();
        assert_eq!(s.stats().buckets, 2);
        let e = s.evict_before(120_000);
        assert_eq!(e.buckets, 1);
        assert_eq!(s.evicted_buckets(), 2);
        assert_eq!(s.evicted_rows(), 3);
    }
    #[test]
    fn negative_delta_cannot_underflow() {
        let mut s = InsightMinutes::new(2, 2).unwrap();
        assert_eq!(s.record(key(1), d(-1), 0), Err(InsightError::Underflow));
    }

    #[test]
    fn protocol_first_seen_tracks_minimum_and_ignores_unknown() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        let mut known = key(1);
        known.protocol = 17;
        s.record(known, d(1), 120_000).unwrap();
        s.record(known, d(1), 60_000).unwrap();
        s.record(key(2), d(1), 1).unwrap();
        assert_eq!(s.protocol_first_seen(17), Some(60_000));
        assert_eq!(s.protocol_first_seen(0), None);
        assert!(s.protocol_first_seen(17).unwrap() < 90_000); // first seen before window
        let mut later = key(3);
        later.protocol = 18;
        s.record(later, d(1), 100_000).unwrap();
        assert!((90_000..120_000).contains(&s.protocol_first_seen(18).unwrap()));
    }

    #[test]
    fn protocol_first_seen_survives_serde_roundtrip() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        let mut k = key(1);
        k.protocol = 17;
        s.record(k, d(5), 59_999).unwrap();
        s.record(k, d(7), 60_000).unwrap();
        let bytes = serde_json::to_vec(&s).unwrap();
        let restored: InsightMinutes = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored.protocol_first_seen(17), Some(59_999));
        let rows: Vec<_> = restored.query(0, 120_000).unwrap().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].2.upload + rows[1].2.upload, 12);
    }

    #[test]
    fn record_error_is_atomic_when_buckets_or_keys_are_full() {
        let mut s = InsightMinutes::new(2, 2).unwrap();
        let mut k1 = key(1);
        k1.protocol = 11;
        let mut k2 = key(2);
        k2.protocol = 12;
        s.record(k1, d(10), 60_000).unwrap();
        s.record(k1, d(20), 120_000).unwrap();
        s.record(k2, d(30), 120_000).unwrap();

        let snapshot_rows: BTreeMap<i64, Vec<(InsightKey, InsightCounts)>> = s
            .buckets
            .iter()
            .map(|(m, rows)| {
                let mut sorted: Vec<_> = rows.iter().map(|(k, c)| (*k, *c)).collect();
                sorted.sort_by_key(|(k, _)| *k);
                (*m, sorted)
            })
            .collect();

        // New key with new protocol underflows when bucket is full: must not evict or pollute.
        let mut bad_new = key(3);
        bad_new.protocol = 99;
        assert_eq!(
            s.record(bad_new, d(-1), 120_000),
            Err(InsightError::Underflow)
        );
        // Existing key overflows when bucket is full.
        assert_eq!(
            s.record(
                k1,
                InsightDelta {
                    upload: i64::MAX,
                    ..Default::default()
                },
                120_000,
            ),
            Err(InsightError::Overflow)
        );
        // New bucket when full with Underflow must not pop_first!
        assert_eq!(
            s.record(bad_new, d(-5), 180_000),
            Err(InsightError::Underflow)
        );
        assert_eq!(
            s.record(bad_new, d(10), -1),
            Err(InsightError::NegativeTimestamp)
        );
        assert_eq!(s.record(bad_new, d(10), 0), Err(InsightError::TooOld));

        let after_rows: BTreeMap<i64, Vec<(InsightKey, InsightCounts)>> = s
            .buckets
            .iter()
            .map(|(m, rows)| {
                let mut sorted: Vec<_> = rows.iter().map(|(k, c)| (*k, *c)).collect();
                sorted.sort_by_key(|(k, _)| *k);
                (*m, sorted)
            })
            .collect();
        assert_eq!(after_rows, snapshot_rows);
        assert_eq!(s.protocol_first_seen(99), None);
        assert_eq!(s.protocol_first_seen(11), Some(60_000));
        assert_eq!(s.protocol_first_seen(12), Some(120_000));
        assert_eq!(s.evicted_buckets(), 0);
        assert_eq!(s.evicted_rows(), 0);
        assert_eq!(s.capacity_evicted_buckets(), 0);
        assert_eq!(s.capacity_evicted_rows(), 0);
        assert_eq!(s.retained_from_minute(), None);
        assert_eq!(s.stats().rows, 3);
        assert!(
            s.rows()
                .all(|(_, _, c)| c.upload > 0 || c.download > 0 || c.packets > 0 || c.flows > 0)
        );
    }

    #[test]
    fn deterministic_victim_eviction_does_not_depend_on_hash_order() {
        let build = |order: &[(u32, i64, i64)]| {
            let mut s = InsightMinutes::new(4, 2).unwrap();
            for &(id, upload, ts) in order {
                s.record(key(id), d(upload), ts).unwrap();
            }
            // Insert 3rd distinct key to trigger victim selection.
            s.record(key(99), d(50), 10_000).unwrap();
            let mut remaining: Vec<u32> = s.rows().map(|(_, k, _)| k.application).collect();
            remaining.sort_unstable();
            (remaining, s.total_counts())
        };

        // Case A: distinct last_seen_ms -> oldest last_seen_ms (key(2) at 1_000) is evicted.
        let seq_a1 = [(1, 5, 5_000), (2, 100, 1_000)];
        let seq_a2 = [(2, 100, 1_000), (1, 5, 5_000)];
        let (rem_a1, tot_a1) = build(&seq_a1);
        let (rem_a2, tot_a2) = build(&seq_a2);
        assert_eq!(rem_a1, vec![1, 99]);
        assert_eq!(rem_a1, rem_a2);
        assert_eq!(tot_a1, tot_a2);

        // Case B: equal last_seen_ms, distinct bytes -> smallest upload+download (key(1) with 5) is evicted.
        let seq_b1 = [(1, 5, 5_000), (2, 100, 5_000)];
        let seq_b2 = [(2, 100, 5_000), (1, 5, 5_000)];
        let (rem_b1, tot_b1) = build(&seq_b1);
        let (rem_b2, tot_b2) = build(&seq_b2);
        assert_eq!(rem_b1, vec![2, 99]);
        assert_eq!(rem_b1, rem_b2);
        assert_eq!(tot_b1, tot_b2);

        // Case C: equal last_seen_ms and equal bytes -> smallest InsightKey (key(1) < key(2)) is evicted.
        let seq_c1 = [(1, 20, 5_000), (2, 20, 5_000)];
        let seq_c2 = [(2, 20, 5_000), (1, 20, 5_000)];
        let (rem_c1, tot_c1) = build(&seq_c1);
        let (rem_c2, tot_c2) = build(&seq_c2);
        assert_eq!(rem_c1, vec![2, 99]);
        assert_eq!(rem_c1, rem_c2);
        assert_eq!(tot_c1, tot_c2);
    }

    #[test]
    fn truncated_distinguishes_startup_retention_and_capacity_across_serde() {
        // 1. Fresh startup (1 minute of data), querying 24h must NOT report truncated.
        let mut s = InsightMinutes::new(1440, 2).unwrap();
        let base_min = 10_000i64;
        s.record(key(1), d(10), base_min * MINUTE_MS).unwrap();
        assert!(!s.truncated(
            (base_min * MINUTE_MS) - MAX_INSIGHT_RETENTION_MS,
            (base_min + 1) * MINUTE_MS
        ));
        assert_eq!(s.retained_from_minute(), None);

        // 2. Run past 24h and roll retention; querying recent 5m must NOT report truncated,
        //    while querying across the evicted boundary MUST report truncated.
        for offset in 1..=1450 {
            s.record(key(1), d(10), (base_min + offset) * MINUTE_MS)
                .unwrap();
        }
        // Capacity bucket eviction fired for 11 buckets (minutes base_min..base_min+11).
        assert_eq!(s.capacity_evicted_buckets(), 11);
        assert_eq!(s.retained_from_minute(), Some(base_min + 11));
        assert!(!s.truncated((base_min + 1445) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(s.truncated(base_min * MINUTE_MS, (base_min + 1451) * MINUTE_MS));

        // Now run normal retention cleanup to drop up to base_min + 100.
        let ret = s.evict_before((base_min + 100) * MINUTE_MS);
        assert_eq!(ret.buckets, 89);
        assert_eq!(s.evicted_buckets(), 100);
        assert_eq!(s.capacity_evicted_buckets(), 11);
        assert_eq!(s.retained_from_minute(), Some(base_min + 100));
        assert!(!s.truncated((base_min + 1445) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(s.truncated((base_min + 99) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));

        // 3. Capacity row eviction in a specific minute marks only windows intersecting that minute.
        let target_min = base_min + 1448;
        s.record(key(2), d(20), target_min * MINUTE_MS).unwrap();
        s.record(key(3), d(30), target_min * MINUTE_MS).unwrap();
        assert_eq!(s.capacity_evicted_rows(), 12); // 11 from evicted buckets + 1 row eviction
        assert!(s.truncated((base_min + 1445) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(!s.truncated((base_min + 1449) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(!s.truncated((base_min + 1445) * MINUTE_MS, target_min * MINUTE_MS));

        // 4. Snapshot serde roundtrip preserves exact truncated & eviction counters.
        let bytes = serde_json::to_vec(&s).unwrap();
        let restored: InsightMinutes = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(restored.evicted_buckets(), s.evicted_buckets());
        assert_eq!(restored.evicted_rows(), s.evicted_rows());
        assert_eq!(
            restored.capacity_evicted_buckets(),
            s.capacity_evicted_buckets()
        );
        assert_eq!(restored.capacity_evicted_rows(), s.capacity_evicted_rows());
        assert_eq!(restored.retained_from_minute(), s.retained_from_minute());
        assert!(restored.truncated((base_min + 1445) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(!restored.truncated((base_min + 1449) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
        assert!(restored.truncated((base_min + 99) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));

        // 5. After retention trims past target_min, recent 5m becomes untruncated again.
        let mut s_trimmed = restored;
        s_trimmed.evict_before((target_min + 1) * MINUTE_MS);
        assert!(!s_trimmed.truncated((target_min + 1) * MINUTE_MS, (base_min + 1451) * MINUTE_MS));
    }

    #[test]
    fn reassign_updates_protocol_first_seen_and_preserves_state_on_failure() {
        let mut s = InsightMinutes::new(4, 2).unwrap();
        let unknown_key = key(1);
        let mut quic_key = key(1);
        quic_key.protocol = 17;
        s.record(unknown_key, d(100), 120_000).unwrap();
        assert_eq!(s.protocol_first_seen(17), None);

        // Reassign moves unknown -> protocol 17 and updates protocol_first_seen.
        assert!(s.reassign(unknown_key, quic_key, d(100), 120_000, 125_000));
        assert_eq!(s.protocol_first_seen(17), Some(120_000));
        assert_eq!(s.stats().rows, 1);

        // Missing source fails without changing state.
        let mut missing_src = key(77);
        missing_src.protocol = 0;
        let mut dst_proto = key(88);
        dst_proto.protocol = 88;
        assert!(!s.reassign(missing_src, dst_proto, d(10), 120_000, 125_000));
        assert_eq!(s.skipped_corrections(), 1);
        assert_eq!(s.protocol_first_seen(88), None);

        // Fill bucket (max_keys_per_bucket = 2) with another key so partial reassign cannot insert dst_proto.
        s.record(key(2), d(50), 120_000).unwrap();
        assert!(!s.reassign(quic_key, dst_proto, d(40), 120_000, 125_000));
        assert_eq!(s.skipped_corrections(), 2);
        assert_eq!(s.protocol_first_seen(88), None);
        assert_eq!(s.total_counts().upload, 150);

        // Underflow on source or overflow on destination fails atomically with no half-update.
        assert!(!s.reassign(quic_key, key(2), d(200), 120_000, 125_000));
        assert_eq!(s.skipped_corrections(), 3);
        assert_eq!(s.total_counts().upload, 150);

        let mut max_s = InsightMinutes::new(4, 2).unwrap();
        max_s.record(key(1), d(50), 60_000).unwrap();
        max_s
            .record(
                key(2),
                InsightDelta {
                    upload: i64::MAX,
                    ..Default::default()
                },
                60_000,
            )
            .unwrap();
        assert!(!max_s.reassign(key(1), key(2), d(10), 60_000, 61_000));
        assert_eq!(max_s.skipped_corrections(), 1);
        let row1 = max_s
            .query(60_000, 120_000)
            .unwrap()
            .find(|(_, k, _)| k.application == 1)
            .unwrap()
            .2;
        assert_eq!(row1.upload, 50);

        // Full move when bucket is at max_keys_per_bucket removes empty source and succeeds.
        assert!(s.reassign(quic_key, dst_proto, d(100), 120_000, 125_000));
        assert_eq!(s.protocol_first_seen(88), Some(120_000));
        assert_eq!(s.stats().rows, 2);
        assert_eq!(s.total_counts().upload, 150);
    }

    #[test]
    fn full_buckets_reject_older_minute_with_too_old() {
        let mut s = InsightMinutes::new(2, 4).unwrap();
        s.record(key(1), d(10), 10 * MINUTE_MS).unwrap();
        s.record(key(1), d(20), 11 * MINUTE_MS).unwrap();

        let mut old_key = key(2);
        old_key.protocol = 55;
        assert_eq!(
            s.record(old_key, d(99), 9 * MINUTE_MS),
            Err(InsightError::TooOld)
        );
        assert_eq!(s.total_counts().upload, 30);
        assert_eq!(s.evicted_buckets(), 0);
        assert_eq!(s.evicted_rows(), 0);
        assert_eq!(s.capacity_evicted_buckets(), 0);
        assert_eq!(s.capacity_evicted_rows(), 0);
        assert_eq!(s.retained_from_minute(), None);
        assert_eq!(s.protocol_first_seen(55), None);
        assert_eq!(s.buckets.keys().copied().collect::<Vec<_>>(), vec![10, 11]);
    }

    #[test]
    fn legacy_snapshot_without_new_eviction_fields_deserializes_with_defaults() {
        let mut s = InsightMinutes::new(8, 8).unwrap();
        s.record(key(1), d(42), 60_000).unwrap();
        let mut value = serde_json::to_value(&s).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.remove("evicted_buckets");
        obj.remove("evicted_rows");
        obj.remove("capacity_evicted_buckets");
        obj.remove("capacity_evicted_rows");
        obj.remove("retained_from_minute");
        obj.remove("capacity_evicted_row_minutes");
        let restored: InsightMinutes = serde_json::from_value(value).unwrap();
        assert_eq!(restored.evicted_buckets(), 0);
        assert_eq!(restored.evicted_rows(), 0);
        assert_eq!(restored.capacity_evicted_buckets(), 0);
        assert_eq!(restored.capacity_evicted_rows(), 0);
        assert_eq!(restored.retained_from_minute(), None);
        assert!(!restored.truncated(0, 120_000));
        assert_eq!(restored.total_counts().upload, 42);
    }
}
