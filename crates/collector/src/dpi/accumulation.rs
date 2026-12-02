use netqmon_protocol::v1::{FlowSampleKey, SamplePacket};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    time::{Duration, Instant},
};

pub(super) const MAX_ACCUMULATED_SAMPLE_PACKETS: usize = 64;
pub(super) const MAX_ACCUMULATED_SAMPLE_BYTES: usize = 256 * 1024;
pub(super) const ACCUMULATION_TTL: Duration = Duration::from_secs(120);
pub(super) const MAX_RETAINED_SAMPLE_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_RETAINED_SAMPLE_FLOWS: usize = 512;

pub(super) type AccumulationKey = [u8; 32];

pub(super) fn accumulation_key(gateway: &str, boot: &str, key: &FlowSampleKey) -> AccumulationKey {
    // Fixed-size index keys even when the gateway or boot ID is long.
    let mut hash = Sha256::new();
    for scope in [gateway, boot] {
        hash.update((scope.len() as u64).to_le_bytes());
        hash.update(scope.as_bytes());
    }
    hash.update(key.encode_to_vec());
    hash.finalize().into()
}

pub(super) struct AccumulatedSample {
    pub(super) packets: Vec<SamplePacket>,
    pub(super) bytes: usize,
    expires: Instant,
}

impl AccumulatedSample {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            packets: Vec::new(),
            bytes: 0,
            expires: now + ACCUMULATION_TTL,
        }
    }

    pub(super) fn append(&mut self, packets: Vec<SamplePacket>) {
        for mut packet in packets {
            if packet.payload.capacity() != packet.payload.len() {
                packet.payload = packet.payload.into_boxed_slice().into_vec();
            }
            let bytes = packet.payload.capacity();
            debug_assert!(bytes <= MAX_ACCUMULATED_SAMPLE_BYTES);
            while self.packets.len() == MAX_ACCUMULATED_SAMPLE_PACKETS
                || self.bytes + bytes > MAX_ACCUMULATED_SAMPLE_BYTES
            {
                self.bytes -= self.packets.remove(0).payload.capacity();
            }
            self.packets.push(packet);
            self.bytes += bytes;
        }
    }
}

#[derive(Default)]
pub(super) struct SignatureAccumulations {
    samples: HashMap<AccumulationKey, AccumulatedSample>,
    expirations: BTreeSet<(Instant, AccumulationKey)>,
    bytes: usize,
}

impl SignatureAccumulations {
    pub(super) fn take(&mut self, key: &AccumulationKey) -> Option<AccumulatedSample> {
        let sample = self.samples.remove(key)?;
        self.expirations.remove(&(sample.expires, *key));
        self.bytes -= sample.bytes;
        Some(sample)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while let Some(&(expires, key)) = self.expirations.first() {
            if expires > now {
                break;
            }
            self.take(&key);
        }
    }

    pub(super) fn store(&mut self, key: AccumulationKey, sample: AccumulatedSample) {
        while self.samples.len() >= MAX_RETAINED_SAMPLE_FLOWS
            || self.bytes + sample.bytes > MAX_RETAINED_SAMPLE_BYTES
        {
            let (_, oldest) = *self.expirations.first().expect("budget exceeded");
            self.take(&oldest);
        }
        self.bytes += sample.bytes;
        self.expirations.insert((sample.expires, key));
        self.samples.insert(key, sample);
    }

    pub(super) fn resume(&mut self, key: &AccumulationKey, now: Instant) -> AccumulatedSample {
        self.take(key)
            .filter(|sample| sample.expires > now)
            .unwrap_or_else(|| AccumulatedSample::new(now))
    }
}

#[cfg(test)]
impl SignatureAccumulations {
    pub(super) fn usage(&self) -> (usize, usize) {
        (self.samples.len(), self.bytes)
    }
}
