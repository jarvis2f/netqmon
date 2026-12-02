//! V2 batch identities, independent of traffic retention.
//!
//! The caller must publish the checkpoint at the same durable boundary as the
//! corresponding accepted batches and replay position. Only accepted batches
//! contribute traffic. A duplicate can be acknowledged as already accepted.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind};

use serde::{Deserialize, Serialize};

const BITMAP_WORDS: usize = 16;
const WINDOW: u64 = BITMAP_WORDS as u64 * u64::BITS as u64;
const CHECKPOINT_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
pub struct BatchIdentity {
    pub gateway_id: String,
    pub boot_id: String,
    pub sequence: u64,
    // Old journal metadata and internal evidence sequences start at zero.
    #[serde(default)]
    pub one_based: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DedupOutcome {
    Accepted,
    Duplicate,
    Rejected(DedupRejection),
}

#[derive(Debug, PartialEq, Eq)]
pub enum DedupRejection {
    /// Fill the gap at `next_sequence` before retrying this batch.
    BeyondWindow { next_sequence: u64 },
    /// Sequence zero after `u64::MAX` is ambiguous with a wrap. Use a fresh boot ID.
    SequenceExhausted,
}

type Gateways = BTreeMap<Box<str>, BTreeMap<Box<str>, BootState>>;

#[derive(Clone)]
pub struct DedupState {
    checkpoint: DedupCheckpoint,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupCheckpoint {
    version: u32,
    gateways: Gateways,
}

impl DedupCheckpoint {
    pub fn to_bytes(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
}

impl Default for DedupState {
    fn default() -> Self {
        Self {
            checkpoint: DedupCheckpoint {
                version: CHECKPOINT_VERSION,
                gateways: BTreeMap::new(),
            },
        }
    }
}

impl DedupState {
    /// Observe a batch that has passed the caller's boot admission checks.
    /// Agent sequences start at one, and internal sequences start at zero.
    pub fn observe(&mut self, id: &BatchIdentity) -> DedupOutcome {
        let gateways = &mut self.checkpoint.gateways;
        if let Some(boot) = gateways
            .get_mut(id.gateway_id.as_str())
            .and_then(|boots| boots.get_mut(id.boot_id.as_str()))
        {
            if id.one_based && boot.next_sequence == 0 {
                // Older V2 snapshots can have Agent batches buffered behind
                // a sequence zero that the wire protocol forbids.
                boot.advance_watermark();
            }
            return boot.observe(id.sequence);
        }

        let mut boot = BootState {
            next_sequence: u64::from(id.one_based),
            ..BootState::default()
        };
        let outcome = boot.observe(id.sequence);
        if outcome == DedupOutcome::Accepted {
            gateways
                .entry(id.gateway_id.as_str().into())
                .or_default()
                .insert(id.boot_id.as_str().into(), boot);
        }
        outcome
    }

    pub fn checkpoint(&self) -> &DedupCheckpoint {
        &self.checkpoint
    }

    pub fn restore(bytes: &[u8]) -> io::Result<Self> {
        let checkpoint: DedupCheckpoint = serde_json::from_slice(bytes)
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
        if checkpoint.version != CHECKPOINT_VERSION
            || !checkpoint
                .gateways
                .values()
                .flat_map(BTreeMap::values)
                .all(BootState::is_valid)
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "unsupported or invalid dedup checkpoint",
            ));
        }
        Ok(Self { checkpoint })
    }

    /// Reclaim only closed boots for which every possible retry has expired.
    /// Before returning true, the caller must establish a durable admission
    /// rule that rejects all future submissions for this gateway/boot and
    /// ensure no previously admitted submission can still reach `observe`.
    /// Apply that rule after restart, before using a reclaimed checkpoint.
    pub fn reclaim_expired_boots(
        &mut self,
        mut retries_expired: impl FnMut(&str, &str) -> bool,
    ) -> usize {
        let mut reclaimed = 0;
        self.checkpoint.gateways.retain(|gateway_id, boots| {
            let previous_count = boots.len();
            boots.retain(|boot_id, _| !retries_expired(gateway_id, boot_id));
            reclaimed += previous_count - boots.len();
            !boots.is_empty()
        });
        reclaimed
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootState {
    next_sequence: u64,
    exhausted: bool,
    // Pending sequences are in (next_sequence, next_sequence + WINDOW].
    // Those sequences each own a distinct slot modulo WINDOW. The slot shared
    // with next_sequence belongs to the far end until the watermark advances.
    pending: [u64; BITMAP_WORDS],
}

impl BootState {
    fn observe(&mut self, sequence: u64) -> DedupOutcome {
        if sequence == 0 && self.has_seen_max() {
            return DedupOutcome::Rejected(DedupRejection::SequenceExhausted);
        }
        if self.exhausted || sequence < self.next_sequence {
            return DedupOutcome::Duplicate;
        }
        let offset = sequence - self.next_sequence;
        if offset > WINDOW {
            return DedupOutcome::Rejected(DedupRejection::BeyondWindow {
                next_sequence: self.next_sequence,
            });
        }
        if offset > 0 {
            let (word, mask) = Self::bitmap_slot(sequence);
            if self.pending[word] & mask != 0 {
                return DedupOutcome::Duplicate;
            }
            self.pending[word] |= mask;
        } else {
            self.advance_watermark();
        }
        DedupOutcome::Accepted
    }

    fn has_seen_max(&self) -> bool {
        if self.exhausted {
            return true;
        }
        let (word, mask) = Self::bitmap_slot(u64::MAX);
        (1..=WINDOW).contains(&(u64::MAX - self.next_sequence)) && self.pending[word] & mask != 0
    }

    fn advance_watermark(&mut self) {
        while let Some(next) = self.next_sequence.checked_add(1) {
            self.next_sequence = next;
            let (word, mask) = Self::bitmap_slot(next);
            if self.pending[word] & mask == 0 {
                return;
            }
            self.pending[word] &= !mask;
        }
        self.exhausted = true;
    }

    fn is_valid(&self) -> bool {
        if self.exhausted && self.next_sequence != u64::MAX {
            return false;
        }
        // Near MAX, the unreachable positions wrap to slots starting at zero.
        let available = (u64::MAX - self.next_sequence).min(WINDOW);
        (0..WINDOW - available).all(|slot| {
            let (word, mask) = Self::bitmap_slot(slot);
            self.pending[word] & mask == 0
        })
    }

    fn bitmap_slot(sequence: u64) -> (usize, u64) {
        let slot = sequence % WINDOW;
        let bits = u64::from(u64::BITS);
        ((slot / bits) as usize, 1 << (slot % bits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DedupOutcome::{Accepted, Duplicate, Rejected};

    fn batch(sequence: u64) -> BatchIdentity {
        BatchIdentity {
            gateway_id: "gateway-1".into(),
            boot_id: "boot-1".into(),
            sequence,
            one_based: false,
        }
    }

    #[test]
    fn duplicate_batch_is_rejected() {
        let mut dedup = DedupState::default();
        let id = batch(0);
        assert_eq!(dedup.observe(&id), Accepted);
        assert_eq!(dedup.observe(&id), Duplicate);
    }

    #[test]
    fn out_of_order_batch_within_window_is_accepted() {
        let mut dedup = DedupState::default();
        for sequence in [5, 3, 1, 0, 4, 2] {
            assert_eq!(dedup.observe(&batch(sequence)), Accepted);
        }
        let boot = &dedup.checkpoint().gateways["gateway-1"]["boot-1"];
        assert_eq!(boot.next_sequence, 6);
        assert_eq!(boot.pending, [0; BITMAP_WORDS]);
        assert_eq!(dedup.observe(&batch(3)), Duplicate);
    }

    #[test]
    fn out_of_order_beyond_window_is_rejected_with_explicit_reason() {
        assert!(size_of::<BootState>() <= 144);
        let mut dedup = DedupState::default();
        let outside = batch(WINDOW + 1);
        let beyond = Rejected(DedupRejection::BeyondWindow { next_sequence: 0 });
        assert_eq!(dedup.observe(&outside), beyond);
        assert!(dedup.checkpoint().gateways.is_empty());

        for sequence in (1..=WINDOW).rev() {
            assert_eq!(dedup.observe(&batch(sequence)), Accepted);
        }
        let before = dedup.checkpoint().to_bytes().unwrap();
        assert_eq!(dedup.observe(&outside), beyond);
        assert_eq!(dedup.checkpoint().to_bytes().unwrap(), before);
        assert_eq!(dedup.observe(&batch(WINDOW)), Duplicate);
        assert_eq!(dedup.observe(&batch(0)), Accepted);
        assert_eq!(dedup.observe(&batch(WINDOW)), Duplicate);
        assert_eq!(dedup.observe(&outside), Accepted);
    }

    #[test]
    fn traffic_retention_does_not_clear_dedup_state() {
        let mut dedup = DedupState::default();
        let id = batch(0);
        assert_eq!(dedup.observe(&id), Accepted);
        let checkpoint = dedup.checkpoint().to_bytes().unwrap();
        let traffic = rusqlite::Connection::open_in_memory().unwrap();
        traffic
            .execute_batch(
                "CREATE TABLE traffic (observed_at INTEGER, bytes INTEGER);
                 INSERT INTO traffic VALUES (10, 42);
                 DELETE FROM traffic WHERE observed_at < 20;",
            )
            .unwrap();
        let count: i64 = traffic
            .query_row("SELECT count(*) FROM traffic", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(dedup.observe(&id), Duplicate);
        assert_eq!(dedup.checkpoint().to_bytes().unwrap(), checkpoint);
        let mut dedup = DedupState::restore(&checkpoint).unwrap();
        assert_eq!(dedup.observe(&id), Duplicate);

        // Simulate a closed boot, a retry deadline, and a durable admission
        // allowlist from which this boot is removed when its deadline expires.
        let mut admitted_boot = Some((id.gateway_id.as_str(), id.boot_id.as_str()));
        assert_eq!(
            dedup.reclaim_expired_boots(|gateway, boot| admitted_boot != Some((gateway, boot))),
            0
        );
        admitted_boot = None;
        assert_eq!(
            dedup.reclaim_expired_boots(|gateway, boot| admitted_boot != Some((gateway, boot))),
            1
        );
        let mut restored = DedupState::restore(&dedup.checkpoint().to_bytes().unwrap()).unwrap();
        assert!(restored.checkpoint().gateways.is_empty());
        let admit = |state: &mut DedupState, id: &BatchIdentity| {
            (admitted_boot == Some((id.gateway_id.as_str(), id.boot_id.as_str())))
                .then(|| state.observe(id))
        };
        assert_eq!(admit(&mut restored, &id), None);
        assert!(restored.checkpoint().gateways.is_empty());
    }

    #[test]
    fn new_boot_id_starts_fresh() {
        let mut dedup = DedupState::default();
        let first = batch(0);
        assert_eq!(dedup.observe(&first), Accepted);
        let other_boot = BatchIdentity {
            boot_id: "boot-2".into(),
            ..batch(0)
        };
        assert_eq!(dedup.observe(&other_boot), Accepted);
        let other_gateway = BatchIdentity {
            gateway_id: "gateway-2".into(),
            ..batch(0)
        };
        assert_eq!(dedup.observe(&other_gateway), Accepted);
        for id in [first, other_boot, other_gateway] {
            assert_eq!(dedup.observe(&id), Duplicate);
        }
    }

    #[test]
    fn checkpoint_roundtrip_restores_dedup_state() {
        let mut dedup = DedupState::default();
        assert_eq!(dedup.observe(&batch(0)), Accepted);
        assert_eq!(dedup.observe(&batch(2)), Accepted);
        let bytes = dedup.checkpoint().to_bytes().unwrap();
        assert!(DedupState::restore(&bytes[..bytes.len() - 1]).is_err());
        let mut restored = DedupState::restore(&bytes).unwrap();
        assert_eq!(restored.observe(&batch(0)), Duplicate);
        assert_eq!(restored.observe(&batch(2)), Duplicate);
        assert_eq!(restored.observe(&batch(1)), Accepted);
        assert_eq!(restored.observe(&batch(3)), Accepted);

        // Resume a boot with one missing sequence before MAX.
        let mut near_end: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        near_end["version"] = (CHECKPOINT_VERSION + 1).into();
        assert!(DedupState::restore(&serde_json::to_vec(&near_end).unwrap()).is_err());
        near_end["version"] = CHECKPOINT_VERSION.into();
        let boot = &mut near_end["gateways"]["gateway-1"]["boot-1"];
        boot["next_sequence"] = (u64::MAX - 1).into();
        assert!(DedupState::restore(&serde_json::to_vec(&near_end).unwrap()).is_err());
        near_end["gateways"]["gateway-1"]["boot-1"]["pending"][0] = 0.into();
        let mut final_sequences =
            DedupState::restore(&serde_json::to_vec(&near_end).unwrap()).unwrap();
        let wrap = Rejected(DedupRejection::SequenceExhausted);
        assert_eq!(final_sequences.observe(&batch(u64::MAX)), Accepted);
        assert_eq!(final_sequences.observe(&batch(0)), wrap);
        assert_eq!(final_sequences.observe(&batch(u64::MAX - 1)), Accepted);
        let mut exhausted =
            DedupState::restore(&final_sequences.checkpoint().to_bytes().unwrap()).unwrap();
        assert_eq!(exhausted.observe(&batch(0)), wrap);
        assert_eq!(exhausted.observe(&batch(u64::MAX)), Duplicate);
    }
}
