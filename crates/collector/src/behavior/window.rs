use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use netqmon_storage::behavior::{
    BehaviorCompleteness, BehaviorCoverage, BehaviorReasonCode as Reason, BehaviorScope,
    BehaviorWindow, FeatureInput, rules::complete_coverage,
};
use netqmon_storage::engine::{BehaviorChange, FlowSessionKey, InternetSlice, session_id_string};

use super::{BehaviorConfig, CACHE_ENTRY_BYTES, MINUTE};

type Key = (FlowSessionKey, InternetSlice);

pub(super) struct Counts {
    gateway: Arc<str>,
    pub upload: u64,
    pub download: u64,
}

impl Counts {
    pub(super) fn input(&self, minute: i64, (key, slice): Key) -> FeatureInput {
        FeatureInput {
            window_minute_ms: minute,
            gateway_id: key.gateway_id,
            device_id: slice.device_id,
            scope: BehaviorScope::Internet,
            session_id: session_id_string(&key, &self.gateway),
            client_ip: key.client_ip.into(),
            client_port: key.client_port,
            remote_ip: key.remote_ip.into(),
            remote_port: key.remote_port,
            protocol: key.protocol,
            direction: key.direction,
            started_at_ms: key.started_at_ms,
            upload_bytes: self.upload,
            download_bytes: self.download,
            application_id: slice.application_id,
            is_unknown: slice.is_unknown,
        }
    }
}

// Charge entry storage, SwissTable load-factor slack, control bytes and
// allocator overhead per peak live row. Gateway strings are interned once per
// gateway in Window::gateways and covered by FIXED_BYTES rather than per row.
pub(super) const ROW_BYTES: u64 = (2 * (size_of::<(Key, Counts)>() + 8) + 32) as u64;
const FIXED_BYTES: u64 = 24 * 1024; // ring, interned gateways, reason sets, headers and scratch
const MAX_INTERNED_GATEWAYS: usize = 64;

#[derive(Default)]
struct Minute {
    rows: HashMap<Key, Counts>,
    degraded_reasons: BTreeSet<Reason>,
    peak_rows: usize,
    charged: u64,
    dirty: bool,
}

impl Minute {
    fn apply(
        &mut self,
        gateway: &Arc<str>,
        event: BehaviorChange,
        free: u64,
    ) -> Result<(), Reason> {
        let (up, down) = (event.upload, event.download);
        if let Some(previous) = event.before {
            let key = (event.session, previous);
            let row = self
                .rows
                .get_mut(&key)
                .ok_or(Reason::DroppedContributions)?;
            if row.upload < up || row.download < down {
                return Err(Reason::DroppedContributions);
            }
            row.upload -= up;
            row.download -= down;
            if row.upload == 0 && row.download == 0 {
                self.rows.remove(&key);
            }
        }
        if let Some(current) = event.after {
            let key = (event.session, current);
            if let Some(row) = self.rows.get_mut(&key) {
                let upload = row.upload.checked_add(up).ok_or(Reason::CounterOverflow)?;
                let download = row
                    .download
                    .checked_add(down)
                    .ok_or(Reason::CounterOverflow)?;
                row.upload = upload;
                row.download = download;
            } else {
                // Only charge when live rows expand the bucket's high-water mark:
                // attribution re-folds remove the old key before inserting the new
                // one and reuse the already-budgeted HashMap capacity.
                if self.rows.len() == self.peak_rows {
                    if free < ROW_BYTES {
                        return Err(Reason::BudgetMemoryExceeded);
                    }
                    self.peak_rows += 1;
                    self.charged += ROW_BYTES;
                }
                self.rows.insert(
                    key,
                    Counts {
                        gateway: gateway.clone(),
                        upload: up,
                        download: down,
                    },
                );
            }
        }
        Ok(())
    }
}

pub(crate) struct Window {
    buckets: std::collections::VecDeque<Minute>,
    /// Buffers events up to one minute ahead of `open_ms` so sub-minute NTP
    /// clock skew between an agent and the collector does not poison the ring.
    future_skew: Option<(i64, Minute)>,
    gateways: Vec<Arc<str>>,
    open_ms: i64,
    observed_since_ms: i64,
    lost_through: Option<i64>,
    pub bytes: u64,
    pub limit: u64,
}

pub(super) fn floor(ms: i64) -> i64 {
    ms - ms.rem_euclid(MINUTE)
}

impl Window {
    pub(super) fn new(config: &BehaviorConfig, now: i64) -> Self {
        let len = 11 + config.late_recompute_minutes.min(2) as usize;
        Self {
            buckets: std::iter::repeat_with(Minute::default).take(len).collect(),
            future_skew: None,
            gateways: Vec::new(),
            open_ms: floor(now),
            observed_since_ms: floor(now.saturating_add(MINUTE - 1)),
            lost_through: None,
            bytes: 0,
            limit: (config.max_memory_bytes * 3 / 4)
                .saturating_sub(FIXED_BYTES + config.cache_limit() as u64 * CACHE_ENTRY_BYTES),
        }
    }

    pub(super) fn intern_gateway(&mut self, gateway: &Arc<str>) -> Arc<str> {
        if let Some(existing) = self
            .gateways
            .iter()
            .find(|item| item.as_ref() == gateway.as_ref())
        {
            return existing.clone();
        }
        if self.gateways.len() < MAX_INTERNED_GATEWAYS {
            self.gateways.push(gateway.clone());
        }
        gateway.clone()
    }

    fn first_ms(&self) -> i64 {
        self.open_ms - (i64::try_from(self.buckets.len()).unwrap() - 1) * MINUTE
    }

    pub(super) fn rotate(&mut self, now: i64) {
        let open = floor(now);
        if open == self.open_ms {
            return;
        }
        let pending_skew = self.future_skew.take();
        if open < self.open_ms {
            self.observed_since_ms = floor(now.saturating_add(MINUTE - 1));
            if let Some((_, skew)) = pending_skew {
                self.bytes -= skew.charged;
            }
            for _ in 0..self.buckets.len() {
                self.bytes -= self.buckets.pop_front().unwrap().charged;
                self.buckets.push_back(Minute::default());
            }
            self.open_ms = open;
        } else {
            let steps = usize::try_from((open - self.open_ms) / MINUTE).unwrap_or(usize::MAX);
            for _ in 0..steps.min(self.buckets.len()) {
                self.bytes -= self.buckets.pop_front().unwrap().charged;
                self.buckets.push_back(Minute::default());
            }
            self.open_ms = open;
            if let Some((skew_minute, skew_bucket)) = pending_skew {
                if skew_minute >= self.first_ms() && skew_minute <= self.open_ms {
                    let index = usize::try_from((skew_minute - self.first_ms()) / MINUTE).unwrap();
                    self.buckets[index] = skew_bucket;
                } else if self.open_ms.checked_add(MINUTE) == Some(skew_minute) {
                    self.future_skew = Some((skew_minute, skew_bucket));
                } else {
                    self.bytes -= skew_bucket.charged;
                }
            }
        }
        if let Some(through) = self.lost_through {
            self.mark_loss(through);
        }
    }

    // A lost batch may include corrections anywhere in the retained ring.
    // Invalidate conservatively through its latest event, including future
    // events that cannot yet fit into the ring.
    pub(super) fn mark_loss(&mut self, through: i64) {
        let end = self.lost_through.unwrap_or(through).max(through);
        self.lost_through = (end > self.open_ms).then_some(end);
        for (minute, bucket) in (self.first_ms()..)
            .step_by(usize::try_from(MINUTE).unwrap())
            .zip(&mut self.buckets)
        {
            if minute <= end {
                bucket.degraded_reasons.insert(Reason::DroppedContributions);
                bucket.dirty = true;
            }
        }
        if let Some((skew_minute, bucket)) = &mut self.future_skew
            && *skew_minute <= end
        {
            bucket.degraded_reasons.insert(Reason::DroppedContributions);
            bucket.dirty = true;
        }
    }

    pub(super) fn apply(&mut self, gateway: &Arc<str>, event: BehaviorChange) {
        if event.minute_ms < self.first_ms() {
            return;
        }
        if self.open_ms.checked_add(MINUTE) == Some(event.minute_ms) {
            let lost_through = self.lost_through;
            let (_, bucket) = self.future_skew.get_or_insert_with(|| {
                let mut minute = Minute::default();
                if lost_through.is_some_and(|end| event.minute_ms <= end) {
                    minute.degraded_reasons.insert(Reason::DroppedContributions);
                }
                (event.minute_ms, minute)
            });
            bucket.dirty = true;
            let previous = bucket.charged;
            if let Err(reason) = bucket.apply(gateway, event, self.limit - self.bytes) {
                bucket.degraded_reasons.insert(reason);
            }
            self.bytes += bucket.charged - previous;
            return;
        }
        let Some(offset_ms) = event.minute_ms.checked_sub(self.first_ms()) else {
            self.mark_loss(event.minute_ms);
            return;
        };
        let Ok(index) = usize::try_from(offset_ms / MINUTE) else {
            self.mark_loss(event.minute_ms);
            return;
        };
        let Some(bucket) = self.buckets.get_mut(index) else {
            self.mark_loss(event.minute_ms);
            return;
        };
        bucket.dirty = true;
        let previous = bucket.charged;
        if let Err(reason) = bucket.apply(gateway, event, self.limit - self.bytes) {
            bucket.degraded_reasons.insert(reason);
        }
        self.bytes += bucket.charged - previous;
    }

    fn minutes(&self, window: BehaviorWindow) -> impl Iterator<Item = (i64, &Minute)> {
        (self.first_ms()..)
            .step_by(usize::try_from(MINUTE).unwrap())
            .zip(&self.buckets)
            .filter(move |(minute, _)| window.contains(*minute))
    }

    pub(super) fn rows(&self, window: BehaviorWindow) -> impl Iterator<Item = (i64, Key, &Counts)> {
        self.minutes(window).flat_map(|(minute, bucket)| {
            bucket
                .rows
                .iter()
                .map(move |(&key, counts)| (minute, key, counts))
        })
    }

    pub(super) fn coverage(&self, window: BehaviorWindow) -> BehaviorCoverage {
        let mut coverage = complete_coverage(window);
        coverage.retained_from_ms = Some(self.observed_since_ms.max(self.first_ms()));
        coverage.detail_loss.since_ms = Some(self.observed_since_ms);
        if window.from_ms() < self.observed_since_ms.max(self.first_ms()) {
            coverage.history_unconfirmed = true;
            coverage.reason_codes.insert(Reason::NotReady);
        }
        for (_, bucket) in self.minutes(window) {
            coverage.reason_codes.extend(&bucket.degraded_reasons);
        }
        if !coverage.reason_codes.is_empty() {
            coverage.completeness = BehaviorCompleteness::Partial;
            coverage.scan_partial = true;
        }
        coverage
    }

    pub(super) fn dirty(&self, window: BehaviorWindow) -> bool {
        self.minutes(window).any(|(_, bucket)| bucket.dirty)
    }

    pub(super) fn published(&mut self) {
        for bucket in &mut self.buckets {
            bucket.dirty = false;
        }
    }
}
