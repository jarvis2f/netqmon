//! In-memory aggregation and signed corrections for explicitly addressed facts.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, RandomState};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

use netqmon_protocol::v1::{Direction, FlowScope};

use crate::fact::{
    ApplicationId, CategoryId, DeviceId, DomainId, GatewayId, IpVersion, OrganizationId,
    ProtocolId, RemoteIpId, TrafficFact,
};
use crate::store::TimeWindow;

pub const ATTRIBUTION_WINDOW_MS: i64 = 60_000;

#[derive(Clone, Copy)]
pub enum AttributionWindow {
    #[cfg(test)]
    Seconds30,
    Seconds60,
    #[cfg(test)]
    Seconds120,
}

impl AttributionWindow {
    const fn as_ms(self) -> i64 {
        match self {
            #[cfg(test)]
            Self::Seconds30 => 30_000,
            Self::Seconds60 => ATTRIBUTION_WINDOW_MS,
            #[cfg(test)]
            Self::Seconds120 => 120_000,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub enum LateEvidencePolicy {
    #[default]
    ApplyAsCorrection,
    #[cfg(test)]
    RejectWithReason,
}

/// A full dimension tuple at one tier. The width distinguishes tiers even
/// when their starts coincide. The caller resolves the contribution's current
/// owner before forming this key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FactAddress {
    bucket_start_ms: i64,
    gateway_id: u64,
    device_id: u64,
    domain_id: u64,
    remote_ip_id: u64,
    bucket_ms: i32,
    application_id: u32,
    category_id: u32,
    organization_id: u32,
    protocol_id: u32,
    scope: u8,
    direction: u8,
    protocol: u8,
    ip_version: u8,
}

impl From<&TrafficFact> for FactAddress {
    fn from(fact: &TrafficFact) -> Self {
        Self {
            bucket_start_ms: fact.bucket_start_ms,
            gateway_id: fact.gateway_id.0,
            device_id: fact.device_id.0,
            domain_id: fact.domain_id.0,
            remote_ip_id: fact.remote_ip_id.0,
            bucket_ms: fact.bucket_ms,
            application_id: u32::try_from(fact.application_id.0)
                .expect("application_id fits in u32"),
            category_id: u32::try_from(fact.category_id.0).expect("category_id fits in u32"),
            organization_id: u32::try_from(fact.organization_id.0)
                .expect("organization_id fits in u32"),
            protocol_id: u32::try_from(fact.protocol_id.0).expect("protocol_id fits in u32"),
            scope: u8::try_from(fact.scope as i32).expect("FlowScope fits in u8"),
            direction: u8::try_from(fact.direction as i32).expect("Direction fits in u8"),
            protocol: fact.protocol,
            ip_version: fact.ip_version as u8,
        }
    }
}

impl FactAddress {
    fn validate(self) -> Result<(), AggregateError> {
        let width = i64::from(self.bucket_ms);
        if width <= 0
            || self.bucket_start_ms % width != 0
            || self.bucket_start_ms.checked_add(width).is_none()
        {
            return Err(AggregateError::InvalidBucket {
                start_ms: self.bucket_start_ms,
                width_ms: self.bucket_ms,
            });
        }
        Ok(())
    }

    fn with_u64_counts(self, counts: RegularCounters) -> TrafficFact {
        TrafficFact {
            bucket_start_ms: self.bucket_start_ms,
            bucket_ms: self.bucket_ms,
            gateway_id: GatewayId(self.gateway_id),
            scope: FlowScope::try_from(i32::from(self.scope)).expect("valid FlowScope"),
            direction: Direction::try_from(i32::from(self.direction)).expect("valid Direction"),
            protocol: self.protocol,
            ip_version: match self.ip_version {
                4 => IpVersion::V4,
                6 => IpVersion::V6,
                _ => unreachable!("valid IpVersion"),
            },
            device_id: DeviceId(self.device_id),
            application_id: ApplicationId(u64::from(self.application_id)),
            category_id: CategoryId(u64::from(self.category_id)),
            organization_id: OrganizationId(u64::from(self.organization_id)),
            protocol_id: ProtocolId(u64::from(self.protocol_id)),
            domain_id: DomainId(self.domain_id),
            remote_ip_id: RemoteIpId(self.remote_ip_id),
            upload_bytes: counts[Counter::UploadBytes as usize],
            download_bytes: counts[Counter::DownloadBytes as usize],
            packets: counts[Counter::Packets as usize],
            flow_count: counts[Counter::FlowCount as usize],
        }
    }

    fn with_counts(self, counts: Counters) -> Result<TrafficFact, AggregateError> {
        let regular = try_u64_counts(counts).ok_or(AggregateError::CounterOverflow)?;
        Ok(self.with_u64_counts(regular))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Counter {
    UploadBytes,
    DownloadBytes,
    Packets,
    FlowCount,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FactRef {
    pub fact: FactAddress,
    pub counter: Counter,
}

/// An immutable correction leg. Each leg has its own ID. The version identifies
/// the evidence revision, so distinct IDs can contribute at the same version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct Correction {
    pub correction_id: u64,
    pub target: FactRef,
    pub delta: i128,
    pub version: u32,
    pub observed_at_ms: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordedCorrection {
    pub correction: Correction,
    pub origin: CorrectionOrigin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorrectionOrigin {
    #[cfg(test)]
    Standalone,
    Pair {
        counterpart_id: u64,
        late_evidence: bool,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub enum ApplyOutcome {
    Applied,
    Duplicate,
}

#[derive(Debug, Eq, PartialEq)]
pub enum AggregateError {
    InvalidBucket {
        start_ms: i64,
        width_ms: i32,
    },
    NegativeCount {
        counter: Counter,
    },
    CounterOverflow,
    InvalidPair,
    PartialReplay,
    CorrectionIdConflict {
        correction_id: u64,
    },
    CorrectionCapacity,
    #[cfg(test)]
    LateEvidence {
        age_ms: i128,
        window_ms: i64,
    },
}

type RegularCounters = [u64; 4];
type Counters = [i128; 4];

const MAX_CORRECTIONS: usize = 4_096;
const INITIAL_CORRECTION_SLOTS: usize = 64;
const CORRECTION_SLOTS: usize = MAX_CORRECTIONS * 2;

struct CorrectionLog {
    slots: Box<[Option<RecordedCorrection>]>,
    hash: RandomState,
    len: usize,
}

impl CorrectionLog {
    fn new() -> Self {
        Self {
            slots: vec![None; INITIAL_CORRECTION_SLOTS].into_boxed_slice(),
            hash: RandomState::new(),
            len: 0,
        }
    }

    fn slot(&self, correction_id: u64) -> usize {
        let mask = self.slots.len() - 1;
        let mut index = usize::try_from(self.hash.hash_one(correction_id) & mask as u64)
            .expect("masked hash is a slot index");
        while let Some(existing) = &self.slots[index] {
            if existing.correction.correction_id == correction_id {
                break;
            }
            index = (index + 1) & mask;
        }
        index
    }

    fn recorded(&self, correction_id: u64) -> Option<RecordedCorrection> {
        self.slots[self.slot(correction_id)]
    }

    fn check_replay(
        &self,
        correction: &Correction,
    ) -> Result<Option<RecordedCorrection>, AggregateError> {
        match self.recorded(correction.correction_id) {
            None => Ok(None),
            Some(existing) if existing.correction == *correction => Ok(Some(existing)),
            Some(_) => Err(AggregateError::CorrectionIdConflict {
                correction_id: correction.correction_id,
            }),
        }
    }

    fn check_capacity(&self, additional: usize) -> Result<(), AggregateError> {
        if self.len + additional > MAX_CORRECTIONS {
            return Err(AggregateError::CorrectionCapacity);
        }
        Ok(())
    }

    fn grow(&mut self) {
        let next_len = (self.slots.len() * 2).min(CORRECTION_SLOTS);
        debug_assert!(next_len > self.slots.len());
        let old_slots = std::mem::replace(&mut self.slots, vec![None; next_len].into_boxed_slice());
        for record in old_slots.into_iter().flatten() {
            let index = self.slot(record.correction.correction_id);
            debug_assert!(self.slots[index].is_none());
            self.slots[index] = Some(record);
        }
    }

    fn insert(&mut self, record: RecordedCorrection) {
        if self.len + 1 > self.slots.len() / 2 && self.slots.len() < CORRECTION_SLOTS {
            self.grow();
        }
        let index = self.slot(record.correction.correction_id);
        debug_assert!(self.slots[index].is_none());
        self.slots[index] = Some(record);
        self.len += 1;
    }
}

#[cfg(test)]
static NEXT_PROJECTION_ID: AtomicU64 = AtomicU64::new(0);

pub struct HotAggregator {
    #[cfg(test)]
    projection_id: u64,
    revision: u64,
    facts: BTreeMap<i64, HashMap<FactAddress, RegularCounters>>,
    overflow_facts: HashMap<FactAddress, Counters>,
    fact_count: usize,
    dirty_buckets: RefCell<BTreeSet<i64>>,
    dirty_since_revision: Cell<u64>,
    corrections: Option<Box<CorrectionLog>>,
    window: AttributionWindow,
    late_evidence_policy: LateEvidencePolicy,
}

impl Default for HotAggregator {
    fn default() -> Self {
        Self::new(AttributionWindow::Seconds60, LateEvidencePolicy::default())
    }
}

impl HotAggregator {
    pub fn new(window: AttributionWindow, late_evidence_policy: LateEvidencePolicy) -> Self {
        Self {
            #[cfg(test)]
            projection_id: NEXT_PROJECTION_ID.fetch_add(1, Ordering::Relaxed),
            revision: 0,
            facts: BTreeMap::new(),
            overflow_facts: HashMap::new(),
            fact_count: 0,
            dirty_buckets: RefCell::new(BTreeSet::new()),
            dirty_since_revision: Cell::new(0),
            corrections: None,
            window,
            late_evidence_policy,
        }
    }

    pub fn apply_fact(&mut self, fact: &TrafficFact) -> Result<(), AggregateError> {
        let address = FactAddress::from(fact);
        address.validate()?;
        if fact.upload_bytes == 0 && fact.download_bytes == 0 && fact.packets == 0 {
            return Ok(());
        }
        let [upload, download, packets, flows] = self.counts(&address);
        let updated = [
            checked_count(upload, fact.upload_bytes.into(), Counter::UploadBytes)?,
            checked_count(download, fact.download_bytes.into(), Counter::DownloadBytes)?,
            checked_count(packets, fact.packets.into(), Counter::Packets)?,
            checked_count(flows, fact.flow_count.into(), Counter::FlowCount)?,
        ];
        self.store_counts(address, updated);
        self.dirty_buckets
            .borrow_mut()
            .insert(address.bucket_start_ms);
        self.revision += 1;
        Ok(())
    }

    /// Apply one explicitly addressed signed contribution. Reattribution
    /// callers should submit both legs together via `apply_correction_pair`.
    #[cfg(test)]
    pub fn apply_correction(
        &mut self,
        correction: &Correction,
    ) -> Result<ApplyOutcome, AggregateError> {
        if let Some(log) = self.corrections.as_deref() {
            if log.check_replay(correction)?.is_some() {
                return Ok(ApplyOutcome::Duplicate);
            }
            log.check_capacity(1)?;
        }
        let counts = self.corrected_counts(correction)?;
        self.commit_correction(*correction, counts, CorrectionOrigin::Standalone);
        Ok(ApplyOutcome::Applied)
    }

    /// Transfer one metric between facts as a single operation.
    #[cfg(test)]
    pub fn apply_correction_pair(
        &mut self,
        debit: &Correction,
        credit: &Correction,
    ) -> Result<ApplyOutcome, AggregateError> {
        self.apply_pair(debit, credit, false)
    }

    /// Reattribute a contribution using its event time and the evidence's
    /// observation time. A coarser tier's bucket boundary is independent of
    /// the contribution's age.
    pub fn apply_attribution(
        &mut self,
        event_at_ms: i64,
        debit: &Correction,
        credit: &Correction,
    ) -> Result<ApplyOutcome, AggregateError> {
        let age_ms = i128::from(debit.observed_at_ms) - i128::from(event_at_ms);
        let window_ms = self.window.as_ms();
        let late = age_ms > i128::from(window_ms);
        #[cfg(test)]
        if late
            && matches!(
                self.late_evidence_policy,
                LateEvidencePolicy::RejectWithReason
            )
        {
            return Err(AggregateError::LateEvidence { age_ms, window_ms });
        }
        let _ = &self.late_evidence_policy;
        self.apply_pair(debit, credit, late)
    }

    #[cfg(test)]
    pub fn read(&self, address: &FactAddress) -> Result<Option<TrafficFact>, AggregateError> {
        if !self.overflow_facts.is_empty()
            && let Some(counts) = self.overflow_facts.get(address)
        {
            return address.with_counts(*counts).map(Some);
        }
        Ok(self
            .facts
            .get(&address.bucket_start_ms)
            .and_then(|bucket| bucket.get(address))
            .map(|counts| address.with_u64_counts(*counts)))
    }

    #[cfg(test)]
    pub(crate) fn revision(&self) -> (u64, u64) {
        (self.projection_id, self.revision)
    }

    pub(crate) fn fact_count(&self) -> usize {
        self.fact_count
    }

    pub(crate) fn facts(
        &self,
        window: TimeWindow,
    ) -> impl Iterator<Item = Result<TrafficFact, AggregateError>> + '_ {
        self.facts_by_bucket(window).map(|(_, fact)| fact)
    }

    pub(crate) fn facts_by_bucket(
        &self,
        window: TimeWindow,
    ) -> impl Iterator<Item = (i64, Result<TrafficFact, AggregateError>)> + '_ {
        let to_ms = window.to_ms.max(window.from_ms);
        let regular = self
            .facts
            .range(window.from_ms..to_ms)
            .flat_map(|(_, bucket)| bucket)
            .filter(|(_, counts)| **counts != [0; 4])
            .map(|(address, counts)| {
                (
                    address.bucket_start_ms,
                    Ok(address.with_u64_counts(*counts)),
                )
            });
        let overflow = (!self.overflow_facts.is_empty())
            .then(move || {
                self.overflow_facts
                    .iter()
                    .filter(move |(address, _)| {
                        (window.from_ms..to_ms).contains(&address.bucket_start_ms)
                    })
                    .map(|(address, counts)| {
                        (address.bucket_start_ms, address.with_counts(*counts))
                    })
            })
            .into_iter()
            .flatten();
        regular.chain(overflow)
    }

    #[cfg(test)]
    pub(crate) fn facts_for_buckets<'a, I>(
        &'a self,
        buckets: I,
    ) -> impl Iterator<Item = (i64, Result<TrafficFact, AggregateError>)> + 'a
    where
        I: IntoIterator<Item = i64> + 'a,
    {
        buckets.into_iter().flat_map(move |bucket| {
            let regular = self
                .facts
                .get(&bucket)
                .into_iter()
                .flat_map(|entries| entries.iter())
                .filter(|(_, counts)| **counts != [0; 4])
                .map(|(address, counts)| {
                    (
                        address.bucket_start_ms,
                        Ok(address.with_u64_counts(*counts)),
                    )
                });
            let overflow = (!self.overflow_facts.is_empty())
                .then(move || {
                    self.overflow_facts
                        .iter()
                        .filter(move |(address, _)| address.bucket_start_ms == bucket)
                        .map(|(address, counts)| {
                            (address.bucket_start_ms, address.with_counts(*counts))
                        })
                })
                .into_iter()
                .flatten();
            regular.chain(overflow)
        })
    }

    pub(crate) fn dirty_buckets(&self) -> Vec<i64> {
        self.dirty_buckets.borrow().iter().copied().collect()
    }

    #[cfg(test)]
    pub(crate) fn dirty_since_revision(&self) -> u64 {
        self.dirty_since_revision.get()
    }

    pub(crate) fn clear_dirty(&self) {
        self.dirty_buckets.borrow_mut().clear();
        self.dirty_since_revision.set(self.revision);
    }

    #[cfg(test)]
    pub(crate) fn clear_dirty_if_revision(&self, revision: u64) -> bool {
        if self.revision == revision {
            self.dirty_buckets.borrow_mut().clear();
            self.dirty_since_revision.set(revision);
            true
        } else {
            false
        }
    }

    pub(crate) fn bucket_starts_before(&self, cutoff: i64) -> impl Iterator<Item = i64> + '_ {
        let overflow_buckets = if self.overflow_facts.is_empty() {
            BTreeSet::new()
        } else {
            self.overflow_facts
                .keys()
                .map(|address| address.bucket_start_ms)
                .filter(|&start| start < cutoff && !self.facts.contains_key(&start))
                .collect()
        };
        self.facts
            .range(..cutoff)
            .map(|(&start, _)| start)
            .chain(overflow_buckets)
    }

    pub(crate) fn unload_before(&mut self, cutoff: i64) {
        let mut changed = false;
        if self
            .facts
            .first_key_value()
            .is_some_and(|(&start, _)| start < cutoff)
        {
            let remaining = self.facts.split_off(&cutoff);
            self.fact_count -= self.facts.values().map(HashMap::len).sum::<usize>();
            self.dirty_buckets
                .borrow_mut()
                .extend(self.facts.keys().copied());
            self.facts = remaining;
            changed = true;
        }
        if !self.overflow_facts.is_empty() {
            let mut dirty = self.dirty_buckets.borrow_mut();
            let before = self.overflow_facts.len();
            self.overflow_facts.retain(|address, _| {
                if address.bucket_start_ms < cutoff {
                    dirty.insert(address.bucket_start_ms);
                    false
                } else {
                    true
                }
            });
            let removed = before - self.overflow_facts.len();
            if removed > 0 {
                self.fact_count -= removed;
                if self.overflow_facts.is_empty() {
                    self.overflow_facts = HashMap::new();
                }
                changed = true;
            }
        }
        if changed {
            self.revision += 1;
        }
    }

    /// Safe when the caller rebuilds from a durable, ordered log and assigns
    /// fresh IDs during projection. Existing facts are left intact.
    pub(crate) fn reset_correction_log(&mut self) {
        self.corrections = None;
    }

    #[cfg(test)]
    pub fn recorded_correction(&self, correction_id: u64) -> Option<RecordedCorrection> {
        self.corrections
            .as_deref()
            .and_then(|log| log.recorded(correction_id))
    }

    fn apply_pair(
        &mut self,
        debit: &Correction,
        credit: &Correction,
        late_evidence: bool,
    ) -> Result<ApplyOutcome, AggregateError> {
        if debit.correction_id == credit.correction_id
            || debit.version != credit.version
            || debit.observed_at_ms != credit.observed_at_ms
            || debit.target.counter != credit.target.counter
            || debit.target.fact == credit.target.fact
            || debit.delta >= 0
            || debit.delta.checked_neg() != Some(credit.delta)
        {
            return Err(AggregateError::InvalidPair);
        }
        if let Some(log) = self.corrections.as_deref() {
            match (log.check_replay(debit)?, log.check_replay(credit)?) {
                (
                    Some(RecordedCorrection {
                        origin: CorrectionOrigin::Pair { counterpart_id, .. },
                        ..
                    }),
                    Some(_),
                ) if counterpart_id == credit.correction_id => return Ok(ApplyOutcome::Duplicate),
                (None, None) => {}
                _ => return Err(AggregateError::PartialReplay),
            }
            log.check_capacity(2)?;
        }
        let debit_counts = self.corrected_counts(debit)?;
        let credit_counts = self.corrected_counts(credit)?;
        self.commit_correction(
            *debit,
            debit_counts,
            CorrectionOrigin::Pair {
                counterpart_id: credit.correction_id,
                late_evidence,
            },
        );
        self.commit_correction(
            *credit,
            credit_counts,
            CorrectionOrigin::Pair {
                counterpart_id: debit.correction_id,
                late_evidence,
            },
        );
        Ok(ApplyOutcome::Applied)
    }

    fn corrected_counts(&self, correction: &Correction) -> Result<Counters, AggregateError> {
        let FactRef { fact, counter } = correction.target;
        fact.validate()?;
        let mut counts = self.counts(&fact);
        let count = &mut counts[counter as usize];
        *count = checked_count(*count, correction.delta, counter)?;
        Ok(counts)
    }

    fn counts(&self, fact: &FactAddress) -> Counters {
        if !self.overflow_facts.is_empty()
            && let Some(counts) = self.overflow_facts.get(fact)
        {
            return *counts;
        }
        self.facts
            .get(&fact.bucket_start_ms)
            .and_then(|bucket| bucket.get(fact))
            .map(|counts| counts.map(i128::from))
            .unwrap_or_default()
    }

    fn store_counts(&mut self, address: FactAddress, counts: Counters) {
        if let Some(regular) = try_u64_counts(counts) {
            let was_overflow =
                !self.overflow_facts.is_empty() && self.overflow_facts.remove(&address).is_some();
            if was_overflow && self.overflow_facts.is_empty() {
                self.overflow_facts = HashMap::new();
            }
            let previous = self
                .facts
                .entry(address.bucket_start_ms)
                .or_default()
                .insert(address, regular);
            if previous.is_none() && !was_overflow {
                self.fact_count += 1;
            }
        } else {
            let mut was_regular = false;
            if let Some(bucket) = self.facts.get_mut(&address.bucket_start_ms) {
                was_regular = bucket.remove(&address).is_some();
                if bucket.is_empty() {
                    self.facts.remove(&address.bucket_start_ms);
                }
            }
            let previous_overflow = self.overflow_facts.insert(address, counts);
            if previous_overflow.is_none() && !was_regular {
                self.fact_count += 1;
            }
        }
    }

    fn commit_correction(
        &mut self,
        correction: Correction,
        counts: Counters,
        origin: CorrectionOrigin,
    ) {
        let address = correction.target.fact;
        self.store_counts(address, counts);
        self.dirty_buckets
            .borrow_mut()
            .insert(address.bucket_start_ms);
        self.revision += 1;
        self.corrections
            .get_or_insert_with(|| Box::new(CorrectionLog::new()))
            .insert(RecordedCorrection { correction, origin });
    }
}

fn try_u64_counts(counts: Counters) -> Option<RegularCounters> {
    Some([
        u64::try_from(counts[0]).ok()?,
        u64::try_from(counts[1]).ok()?,
        u64::try_from(counts[2]).ok()?,
        u64::try_from(counts[3]).ok()?,
    ])
}

fn checked_count(count: i128, delta: i128, counter: Counter) -> Result<i128, AggregateError> {
    let result = count
        .checked_add(delta)
        .ok_or(AggregateError::CounterOverflow)?;
    if result < 0 {
        return Err(AggregateError::NegativeCount { counter });
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
