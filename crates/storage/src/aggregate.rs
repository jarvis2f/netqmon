//! In-memory V2 aggregation and signed corrections for explicitly addressed facts.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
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
    Seconds30,
    Seconds60,
    Seconds120,
}

impl AttributionWindow {
    const fn as_ms(self) -> i64 {
        match self {
            Self::Seconds30 => 30_000,
            Self::Seconds60 => ATTRIBUTION_WINDOW_MS,
            Self::Seconds120 => 120_000,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub enum LateEvidencePolicy {
    #[default]
    ApplyAsCorrection,
    RejectWithReason,
}

/// A full dimension tuple at one tier. The width distinguishes tiers even
/// when their starts coincide. The caller resolves the contribution's current
/// owner before forming this key.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FactAddress {
    pub bucket_start_ms: i64,
    pub bucket_ms: i32,
    pub gateway_id: GatewayId,
    pub scope: FlowScope,
    pub direction: Direction,
    pub protocol: u8,
    pub ip_version: IpVersion,
    pub device_id: DeviceId,
    pub application_id: ApplicationId,
    pub category_id: CategoryId,
    pub organization_id: OrganizationId,
    pub protocol_id: ProtocolId,
    pub domain_id: DomainId,
    pub remote_ip_id: RemoteIpId,
}

impl From<&TrafficFact> for FactAddress {
    fn from(fact: &TrafficFact) -> Self {
        Self {
            bucket_start_ms: fact.bucket_start_ms,
            bucket_ms: fact.bucket_ms,
            gateway_id: fact.gateway_id,
            scope: fact.scope,
            direction: fact.direction,
            protocol: fact.protocol,
            ip_version: fact.ip_version,
            device_id: fact.device_id,
            application_id: fact.application_id,
            category_id: fact.category_id,
            organization_id: fact.organization_id,
            protocol_id: fact.protocol_id,
            domain_id: fact.domain_id,
            remote_ip_id: fact.remote_ip_id,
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

    fn with_counts(self, counts: Counters) -> Result<TrafficFact, AggregateError> {
        let read = |counter: Counter| {
            u64::try_from(counts[counter as usize]).map_err(|_| AggregateError::CounterOverflow)
        };
        Ok(TrafficFact {
            bucket_start_ms: self.bucket_start_ms,
            bucket_ms: self.bucket_ms,
            gateway_id: self.gateway_id,
            scope: self.scope,
            direction: self.direction,
            protocol: self.protocol,
            ip_version: self.ip_version,
            device_id: self.device_id,
            application_id: self.application_id,
            category_id: self.category_id,
            organization_id: self.organization_id,
            protocol_id: self.protocol_id,
            domain_id: self.domain_id,
            remote_ip_id: self.remote_ip_id,
            upload_bytes: read(Counter::UploadBytes)?,
            download_bytes: read(Counter::DownloadBytes)?,
            packets: read(Counter::Packets)?,
            flow_count: read(Counter::FlowCount)?,
        })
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
#[allow(clippy::struct_field_names)] // Keep the correction ID explicit in the record.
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
    InvalidBucket { start_ms: i64, width_ms: i32 },
    NegativeCount { counter: Counter },
    CounterOverflow,
    InvalidPair,
    PartialReplay,
    CorrectionIdConflict { correction_id: u64 },
    CorrectionCapacity,
    LateEvidence { age_ms: i128, window_ms: i64 },
}

type Counters = [i128; 4];

const MAX_CORRECTIONS: usize = 4_096;
// Keep exact replay detection at a fixed allocation and at most 50% load.
const CORRECTION_SLOTS: usize = MAX_CORRECTIONS * 2;

struct CorrectionLog {
    slots: Box<[Option<RecordedCorrection>]>,
    hash: RandomState,
    len: usize,
}

impl CorrectionLog {
    fn new() -> Self {
        Self {
            slots: vec![None; CORRECTION_SLOTS].into_boxed_slice(),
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
        if self.len + additional > self.slots.len() / 2 {
            // Reclaim only after durable publication can identify all old IDs.
            return Err(AggregateError::CorrectionCapacity);
        }
        Ok(())
    }

    fn insert(&mut self, record: RecordedCorrection) {
        let index = self.slot(record.correction.correction_id);
        debug_assert!(self.slots[index].is_none());
        self.slots[index] = Some(record);
        self.len += 1;
    }
}

static NEXT_PROJECTION_ID: AtomicU64 = AtomicU64::new(0);

pub struct HotAggregator {
    // Replays and separate backends can have the same local revision.
    projection_id: u64,
    revision: u64,
    facts: BTreeMap<i64, HashMap<FactAddress, Counters>>,
    fact_count: usize,
    corrections: CorrectionLog,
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
            projection_id: NEXT_PROJECTION_ID.fetch_add(1, Ordering::Relaxed),
            revision: 0,
            facts: BTreeMap::new(),
            fact_count: 0,
            corrections: CorrectionLog::new(),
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
        let counts = self
            .facts
            .entry(address.bucket_start_ms)
            .or_default()
            .entry(address)
            .or_insert_with(|| {
                self.fact_count += 1;
                [0; 4]
            });
        let [upload, download, packets, flows] = *counts;
        *counts = [
            checked_count(upload, fact.upload_bytes.into(), Counter::UploadBytes)?,
            checked_count(download, fact.download_bytes.into(), Counter::DownloadBytes)?,
            checked_count(packets, fact.packets.into(), Counter::Packets)?,
            checked_count(flows, fact.flow_count.into(), Counter::FlowCount)?,
        ];
        self.revision += 1;
        Ok(())
    }

    /// Apply one explicitly addressed signed contribution. Reattribution
    /// callers should submit both legs together via `apply_correction_pair`.
    pub fn apply_correction(
        &mut self,
        correction: &Correction,
    ) -> Result<ApplyOutcome, AggregateError> {
        if self.corrections.check_replay(correction)?.is_some() {
            return Ok(ApplyOutcome::Duplicate);
        }
        self.corrections.check_capacity(1)?;
        let counts = self.corrected_counts(correction)?;
        self.commit_correction(*correction, counts, CorrectionOrigin::Standalone);
        Ok(ApplyOutcome::Applied)
    }

    /// Transfer one metric between facts as a single operation.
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
        if late
            && matches!(
                self.late_evidence_policy,
                LateEvidencePolicy::RejectWithReason
            )
        {
            return Err(AggregateError::LateEvidence { age_ms, window_ms });
        }
        self.apply_pair(debit, credit, late)
    }

    pub fn read(&self, address: &FactAddress) -> Result<Option<TrafficFact>, AggregateError> {
        self.facts
            .get(&address.bucket_start_ms)
            .and_then(|bucket| bucket.get(address))
            .map(|counts| address.with_counts(*counts))
            .transpose()
    }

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
        self.facts
            .range(window.from_ms..window.to_ms.max(window.from_ms))
            .flat_map(|(_, bucket)| bucket)
            .filter(|(_, counts)| **counts != [0; 4])
            .map(|(address, counts)| (address.bucket_start_ms, address.with_counts(*counts)))
    }

    pub(crate) fn bucket_starts_before(&self, cutoff: i64) -> impl Iterator<Item = i64> + '_ {
        self.facts.range(..cutoff).map(|(&start, _)| start)
    }

    pub(crate) fn unload_before(&mut self, cutoff: i64) {
        if self
            .facts
            .first_key_value()
            .is_some_and(|(&start, _)| start < cutoff)
        {
            let remaining = self.facts.split_off(&cutoff);
            self.fact_count -= self.facts.values().map(HashMap::len).sum::<usize>();
            self.facts = remaining;
            self.revision += 1;
        }
    }

    /// Safe when the caller rebuilds from a durable, ordered log and assigns
    /// fresh IDs during projection. Existing facts are left intact.
    pub(crate) fn reset_correction_log(&mut self) {
        self.corrections.slots.fill(None);
        self.corrections.len = 0;
    }

    pub fn recorded_correction(&self, correction_id: u64) -> Option<RecordedCorrection> {
        self.corrections.recorded(correction_id)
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
        match (
            self.corrections.check_replay(debit)?,
            self.corrections.check_replay(credit)?,
        ) {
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
        self.corrections.check_capacity(2)?;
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
        self.facts
            .get(&fact.bucket_start_ms)
            .and_then(|bucket| bucket.get(fact))
            .copied()
            .unwrap_or_default()
    }

    fn commit_correction(
        &mut self,
        correction: Correction,
        counts: Counters,
        origin: CorrectionOrigin,
    ) {
        let address = correction.target.fact;
        let previous = self
            .facts
            .entry(address.bucket_start_ms)
            .or_default()
            .insert(address, counts);
        self.fact_count += usize::from(previous.is_none());
        self.revision += 1;
        self.corrections
            .insert(RecordedCorrection { correction, origin });
    }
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
