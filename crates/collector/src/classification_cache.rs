use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use netqmon_classifier_client::RuleContext;
use sha2::{Digest, Sha256};

use crate::CacheGeneration;
use crate::classifier::{ClassificationInput, ClassificationResult, ClassifierHandle};

#[cfg(test)]
mod tests;

const CLASSIFICATION_CACHE_CAPACITY: usize = 8192;
const CLASSIFICATION_CACHE_TTL: Duration = Duration::from_secs(600);
const GENERATION_PROBE_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct ClassificationKey {
    remote_ip: IpAddr,
    remote_port: u16,
    protocol: u8,
    evidence_digest: [u8; 32],
}

impl ClassificationKey {
    pub(super) fn new(
        input: &ClassificationInput<'_>,
        dns_domain: Option<&str>,
        hostname: Option<&str>,
    ) -> Self {
        Self {
            remote_ip: input.remote_ip,
            remote_port: input.remote_port,
            protocol: input.protocol,
            evidence_digest: evidence_digest(input, dns_domain, hostname),
        }
    }
}

fn evidence_digest(
    input: &ClassificationInput<'_>,
    dns_domain: Option<&str>,
    hostname: Option<&str>,
) -> [u8; 32] {
    fn hash_text(hash: &mut Sha256, text: Option<&str>) {
        hash.update([u8::from(text.is_some())]);
        if let Some(text) = text {
            hash.update((text.len() as u64).to_le_bytes());
            hash.update(text.as_bytes());
        }
    }

    let mut hash = Sha256::new();
    hash_text(&mut hash, dns_domain);
    hash_text(&mut hash, hostname);
    hash_text(&mut hash, input.domain);
    hash.update([input.protocol, u8::from(input.remote_asn.is_some())]);
    hash.update(input.remote_asn.unwrap_or_default().to_le_bytes());
    hash.update([u8::from(input.dpi.is_some())]);
    if let Some(dpi) = input.dpi {
        hash_text(&mut hash, Some(dpi.protocol));
        hash_text(&mut hash, dpi.application_protocol);
        hash_text(&mut hash, Some(dpi.source));
        hash.update(dpi.confidence.to_bits().to_le_bytes());
    }
    hash.update((input.signatures.len() as u64).to_le_bytes());
    for signature in &input.signatures {
        hash_text(&mut hash, Some(&signature.application_id));
        hash.update(signature.confidence.to_bits().to_le_bytes());
        hash.update(signature.signature_hits.to_le_bytes());
    }
    hash.finalize().into()
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct VersionedKey {
    flow: ClassificationKey,
    generation: Arc<CacheGeneration>,
}

struct Entry {
    result: ClassificationResult,
    use_hostname: bool,
    expires_at: Instant,
    access: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub generation_invalidations: u64,
}

pub(super) struct ClassificationCache {
    entries: HashMap<Arc<VersionedKey>, Entry>,
    lru: BTreeMap<u64, Arc<VersionedKey>>,
    access: u64,
    capacity: usize,
    generation: Option<Arc<CacheGeneration>>,
    last_probe: Option<Instant>,
    stats: CacheStats,
    #[cfg(test)]
    test_now: Option<Instant>,
}

impl Default for ClassificationCache {
    fn default() -> Self {
        Self::new(CLASSIFICATION_CACHE_CAPACITY)
    }
}

impl ClassificationCache {
    #[cfg(feature = "memory-sim")]
    pub(crate) fn memprobe_stats(&self) -> (usize, u64) {
        let entries = self.entries.len();
        let map_table =
            self.entries.capacity() * (std::mem::size_of::<(Arc<VersionedKey>, Entry)>() + 8);
        let arc_nodes = entries * (16 + std::mem::size_of::<VersionedKey>());
        let lru_nodes = self.lru.len() * (std::mem::size_of::<(u64, Arc<VersionedKey>)>() + 24);
        let generation_bytes = self.generation.as_ref().map_or(0, |generation| {
            std::mem::size_of::<CacheGeneration>() + generation.instance_id.capacity()
        });
        let payload: usize = self
            .entries
            .values()
            .map(|entry| {
                let result = &entry.result;
                let mut bytes = 64;
                if let Some(app) = &result.application {
                    bytes += app.id.capacity();
                }
                if let Some(org) = &result.organization {
                    bytes += org.id.capacity();
                }
                if let Some(proto) = &result.protocol {
                    bytes += proto.id.capacity();
                }
                if let Some(role) = &result.traffic_role {
                    bytes += role.capacity();
                }
                bytes += result.evidence.capacity()
                    * std::mem::size_of::<netqmon_classifier_client::ClassificationEvidence>();
                bytes += result
                    .evidence
                    .iter()
                    .map(|item| {
                        item.evidence_type.capacity()
                            + item.value.capacity()
                            + item.source.capacity()
                    })
                    .sum::<usize>();
                bytes
            })
            .sum();
        (
            entries,
            (map_table + arc_nodes + lru_nodes + generation_bytes + payload) as u64,
        )
    }

    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru: BTreeMap::new(),
            access: 0,
            capacity,
            generation: None,
            last_probe: None,
            stats: CacheStats::default(),
            #[cfg(test)]
            test_now: None,
        }
    }

    pub(super) fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.test_now {
            return now;
        }
        Instant::now()
    }

    pub(super) fn stats(&self) -> CacheStats {
        self.stats
    }

    pub(super) fn generation(&self) -> Option<Arc<CacheGeneration>> {
        self.generation.clone()
    }

    pub(super) fn observe_generation(&mut self, context: Option<&RuleContext>) {
        let Some(context) = context else {
            return;
        };
        if let Some(generation) = &self.generation {
            if generation.matches_context(context) {
                return;
            }
            self.stats.generation_invalidations += 1;
            self.clear();
        }
        self.generation = Some(Arc::new(CacheGeneration::from_context(context)));
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
    }

    pub(super) fn discard_hits(&mut self, hits: u64) {
        self.stats.hits -= hits;
        self.stats.misses += hits;
    }

    pub(super) fn get(
        &mut self,
        flow: &ClassificationKey,
        classifier: &ClassifierHandle,
    ) -> Option<(ClassificationResult, bool)> {
        let result = self.lookup(flow, classifier);
        if result.is_some() {
            self.stats.hits += 1;
        } else {
            self.stats.misses += 1;
        }
        result
    }

    fn lookup(
        &mut self,
        flow: &ClassificationKey,
        classifier: &ClassifierHandle,
    ) -> Option<(ClassificationResult, bool)> {
        let key = VersionedKey {
            flow: flow.clone(),
            generation: Arc::clone(self.generation.as_ref()?),
        };
        let entry = self.entries.get(&key)?;
        if entry.expires_at <= self.now() {
            self.lru.remove(&entry.access);
            self.entries.remove(&key);
            return None;
        }
        if !self.validate_generation(classifier) {
            return None;
        }

        let entry = self.entries.get_mut(&key)?;
        let key = self.lru.remove(&entry.access).expect("entry is in LRU");
        self.access += 1;
        entry.access = self.access;
        self.lru.insert(entry.access, key);
        Some((entry.result.clone(), entry.use_hostname))
    }

    pub(super) fn validate_generation(&mut self, classifier: &ClassifierHandle) -> bool {
        if !classifier.is_ready() {
            self.clear();
            return false;
        }
        let now = self.now();
        if self
            .last_probe
            .is_some_and(|last| now.duration_since(last) < GENERATION_PROBE_INTERVAL)
        {
            return true;
        }
        self.last_probe = Some(now);
        if let Ok(Some(context)) = classifier.probe_rule_context() {
            let unchanged = self
                .generation
                .as_ref()
                .is_some_and(|generation| generation.matches_context(&context));
            self.observe_generation(Some(&context));
            return unchanged;
        }
        self.clear();
        false
    }

    pub(super) fn insert(
        &mut self,
        flow: ClassificationKey,
        result: ClassificationResult,
        use_hostname: bool,
        now: Instant,
    ) {
        let Some(generation) = self.generation.clone() else {
            return;
        };
        if self.capacity == 0 {
            return;
        }
        self.last_probe.get_or_insert(now);
        let key = Arc::new(VersionedKey { flow, generation });
        self.access += 1;
        let entry = Entry {
            result,
            use_hostname,
            expires_at: now + CLASSIFICATION_CACHE_TTL,
            access: self.access,
        };
        if let Some(previous) = self.entries.insert(Arc::clone(&key), entry) {
            self.lru.remove(&previous.access);
        }
        self.lru.insert(self.access, key);
        if self.entries.len() > self.capacity {
            let (_, oldest_key) = self.lru.pop_first().expect("LRU has entries");
            self.entries.remove(&oldest_key);
            self.stats.evictions += 1;
        }
    }
}
