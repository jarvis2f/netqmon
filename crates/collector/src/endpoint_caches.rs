use std::collections::BTreeMap;

use crate::*;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct ServiceBindingKey {
    pub(crate) ip: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) port: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct FaviconEndpointIdentity {
    pub(crate) application_id: String,
    pub(crate) organization_id: String,
    pub(crate) traffic_class: String,
    pub(crate) evidence_json: String,
    pub(crate) expires_at: u64,
}

#[derive(Debug)]
pub(crate) struct FaviconEndpointCache {
    pub(crate) identities: HashMap<ServiceBindingKey, FaviconEndpointIdentity>,
    pub(crate) outstanding: HashMap<String, (ServiceBindingKey, u64)>,
    pub(crate) last_requested: HashMap<ServiceBindingKey, u64>,
    pub(crate) generation: Option<CacheGeneration>,
    pub(crate) next_request: u64,
    pub(crate) ttl_ms: u64,
    pub(crate) retry_ms: u64,
}

impl Default for FaviconEndpointCache {
    fn default() -> Self {
        Self {
            identities: HashMap::new(),
            outstanding: HashMap::new(),
            last_requested: HashMap::new(),
            generation: None,
            next_request: 0,
            ttl_ms: 24 * 60 * 60 * 1_000,
            retry_ms: 6 * 60 * 60 * 1_000,
        }
    }
}

impl FaviconEndpointCache {
    pub(crate) fn observe_generation(&mut self, ctx: Option<&RuleContext>) {
        let Some(ctx) = ctx else { return };
        let next = CacheGeneration::from_context(ctx);
        if self.generation.as_ref() != Some(&next) {
            self.identities.clear();
            self.outstanding.clear();
            self.last_requested.clear();
            self.generation = Some(next);
        }
    }

    pub(crate) fn observe_results(
        &mut self,
        classifier: &ClassifierHandle,
        batch: &TelemetryBatch,
    ) {
        let now = if batch.sent_at == 0 {
            unix_time_ms()
        } else {
            batch.sent_at
        };
        self.expire(now);
        for result in &batch.probe_results {
            let Some((requested_key, _)) = self.outstanding.remove(&result.request_id) else {
                continue;
            };
            let Some(ProbeOutcome::Favicon(favicon)) = result.outcome.as_ref() else {
                continue;
            };
            let Some(ip) = decode_ip(&favicon.target_ip) else {
                continue;
            };
            let Ok(port) = u16::try_from(favicon.port) else {
                continue;
            };
            let key = ServiceBindingKey {
                ip,
                protocol: 6,
                port,
            };
            if key != requested_key || result.status != "ok" {
                continue;
            }
            let mut matches = favicon
                .sha256
                .iter()
                .filter_map(|digest| classifier.classify_favicon_sha256(digest).ok())
                .filter(|classification| classification.application.is_some())
                .collect::<Vec<_>>();
            matches.sort_by(|left, right| {
                left.application
                    .as_ref()
                    .map(|value| &value.id)
                    .cmp(&right.application.as_ref().map(|value| &value.id))
            });
            matches.dedup_by(|left, right| {
                left.application.as_ref().map(|value| &value.id)
                    == right.application.as_ref().map(|value| &value.id)
            });
            if matches.len() != 1 {
                self.identities.remove(&key);
                continue;
            }
            let classification = matches.pop().expect("one favicon classification");
            let application_id = classification.application.expect("matched application").id;
            let organization_id = classification
                .organization
                .expect("matched organization")
                .id;
            let traffic_class = classification
                .traffic_class
                .expect("matched traffic class")
                .id;
            let evidence_json = serde_json::to_string(
                &classification
                    .evidence
                    .iter()
                    .map(|evidence| {
                        json!({
                            "type": evidence.evidence_type,
                            "value": evidence.value,
                            "source": evidence.source,
                            "weight": evidence.weight,
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".to_owned());
            self.identities.insert(
                key,
                FaviconEndpointIdentity {
                    application_id,
                    organization_id,
                    traffic_class,
                    evidence_json,
                    expires_at: now.saturating_add(self.ttl_ms),
                },
            );
        }
    }

    pub(crate) fn schedule(
        &mut self,
        batch: &TelemetryBatch,
        attributions: &[FlowAttribution],
        now: u64,
    ) -> Vec<ProbeRequest> {
        self.expire(now);
        let mut requests = Vec::new();
        for (flow, attribution) in batch.flows.iter().zip(attributions) {
            if requests.len() >= 8 || flow.protocol != 6 || attribution.application_id != "unknown"
            {
                continue;
            }
            let Some(ip) = decode_ip(&flow.remote_ip).filter(|ip| is_private_endpoint(*ip)) else {
                continue;
            };
            let Ok(port) = u16::try_from(flow.remote_port) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let key = ServiceBindingKey {
                ip,
                protocol: 6,
                port,
            };
            if self.identities.contains_key(&key)
                || self
                    .outstanding
                    .values()
                    .any(|(pending, _)| pending == &key)
                || self
                    .last_requested
                    .get(&key)
                    .is_some_and(|last| last.saturating_add(self.retry_ms) > now)
            {
                continue;
            }
            self.next_request = self.next_request.saturating_add(1);
            let request_id = format!("{}-{}", batch.sequence, self.next_request);
            self.outstanding
                .insert(request_id.clone(), (key.clone(), now));
            self.last_requested.insert(key, now);
            requests.push(ProbeRequest {
                request_id,
                target: Some(ProbeTarget::Favicon(FaviconProbe {
                    target_ip: flow.remote_ip.clone(),
                    port: flow.remote_port,
                })),
            });
        }
        requests
    }

    pub(crate) fn identity(
        &self,
        key: &ServiceBindingKey,
        now: u64,
    ) -> Option<&FaviconEndpointIdentity> {
        self.identities
            .get(key)
            .filter(|identity| identity.expires_at > now)
    }

    pub(crate) fn expire(&mut self, now: u64) {
        self.identities
            .retain(|_, identity| identity.expires_at > now);
        self.outstanding
            .retain(|_, (_, requested)| requested.saturating_add(self.retry_ms) > now);
        self.last_requested
            .retain(|_, requested| requested.saturating_add(self.retry_ms) > now);
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ServiceBinding {
    pub(crate) attribution: FlowAttribution,
    pub(crate) source: String,
    pub(crate) last_seen: u64,
    pub(crate) expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheGeneration {
    pub(crate) instance_id: String,
    pub(crate) rule_generation: u64,
    pub(crate) entitlement_epoch: u64,
}

impl CacheGeneration {
    pub(crate) fn from_context(ctx: &RuleContext) -> Self {
        Self {
            instance_id: ctx.instance_id.clone(),
            rule_generation: ctx.rule_generation,
            entitlement_epoch: ctx.entitlement_epoch,
        }
    }

    pub(crate) fn matches_context(&self, context: &RuleContext) -> bool {
        self.instance_id == context.instance_id
            && self.rule_generation == context.rule_generation
            && self.entitlement_epoch == context.entitlement_epoch
    }
}

#[derive(Debug)]
pub(crate) struct ServiceBindingCache {
    pub(crate) entries: HashMap<ServiceBindingKey, ServiceBinding>,
    pub(crate) generation: Option<CacheGeneration>,
    pub(crate) ttl_ms: u64,
    pub(crate) max_entries: usize,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct DnsDomainKey {
    pub(crate) gateway_id: Arc<str>,
    pub(crate) client_ip: Vec<u8>,
    pub(crate) answer_ip: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsDomainValue {
    pub(crate) domain: String,
    pub(crate) observed_at: u64,
}

pub(crate) const DNS_DOMAIN_CACHE_MAX_ENTRIES: usize = 100_000;
const DNS_BUCKET_MS: u64 = 1_000;

fn dns_bucket_key(observed_at: u64) -> u64 {
    observed_at / DNS_BUCKET_MS
}

#[derive(Debug)]
pub(crate) struct DnsDomainCache {
    pub(crate) entries: HashMap<Arc<DnsDomainKey>, DnsDomainValue>,
    /// Observed-at buckets share the Arc key with `entries`, so expiration
    /// removes whole buckets instead of scanning the full cache on every batch.
    pub(crate) buckets: BTreeMap<u64, Vec<Arc<DnsDomainKey>>>,
    pub(crate) ttl_ms: u64,
    pub(crate) max_entries: usize,
    pub(crate) evicted_until: Option<u64>,
    pub(crate) oldest_observed_at: Option<u64>,
    pub(crate) evictions: u64,
    pub(crate) expirations: u64,
}

impl Default for DnsDomainCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            buckets: BTreeMap::new(),
            ttl_ms: 6 * 60 * 60 * 1_000,
            max_entries: DNS_DOMAIN_CACHE_MAX_ENTRIES,
            evicted_until: None,
            oldest_observed_at: None,
            evictions: 0,
            expirations: 0,
        }
    }
}

impl DnsDomainCache {
    fn rebuild_buckets(&mut self) {
        self.buckets.clear();
        for (key, value) in &self.entries {
            self.buckets
                .entry(dns_bucket_key(value.observed_at))
                .or_default()
                .push(Arc::clone(key));
        }
        self.oldest_observed_at = self.oldest_entry_timestamp();
    }

    fn oldest_entry_timestamp(&self) -> Option<u64> {
        let (_, bucket) = self.buckets.first_key_value()?;
        bucket
            .iter()
            .filter_map(|key| {
                self.entries
                    .get(key.as_ref())
                    .map(|value| value.observed_at)
            })
            .min()
    }

    fn remove_bucket_entry(&mut self, key: &Arc<DnsDomainKey>, observed_at: u64) {
        let bucket_key = dns_bucket_key(observed_at);
        if let Some(bucket) = self.buckets.get_mut(&bucket_key) {
            if let Some(index) = bucket.iter().position(|item| Arc::ptr_eq(item, key)) {
                bucket.swap_remove(index);
            }
            if bucket.is_empty() {
                self.buckets.remove(&bucket_key);
            }
        }
    }

    fn evict_oldest(&mut self) -> Option<u64> {
        let (bucket_key, index, key) = {
            let (&bucket_key, bucket) = self.buckets.first_key_value()?;
            let (index, key) = bucket
                .iter()
                .enumerate()
                .min_by_key(|(_, key)| {
                    self.entries
                        .get(key.as_ref())
                        .map_or(u64::MAX, |value| value.observed_at)
                })
                .map(|(index, key)| (index, key.clone()))?;
            (bucket_key, index, key)
        };
        if let Some(bucket) = self.buckets.get_mut(&bucket_key) {
            bucket.swap_remove(index);
            if bucket.is_empty() {
                self.buckets.remove(&bucket_key);
            }
        }
        let value = self.entries.remove(key.as_ref())?;
        self.evictions = self.evictions.saturating_add(1);
        Some(value.observed_at)
    }

    pub(crate) fn observe(&mut self, batch: &TelemetryBatch) {
        if self.buckets.is_empty() && !self.entries.is_empty() {
            self.rebuild_buckets();
        }
        let mut gateway_id: Option<Arc<str>> = None;
        for observation in &batch.dns_observations {
            if observation.domain.is_empty() || observation.answer_ip.is_empty() {
                continue;
            }
            let gateway_id =
                Arc::clone(gateway_id.get_or_insert_with(|| Arc::from(batch.gateway_id.as_str())));
            let key = Arc::new(DnsDomainKey {
                gateway_id,
                client_ip: observation.client_ip.clone(),
                answer_ip: observation.answer_ip.clone(),
            });
            let observed_at = observation.observed_at_unix_ms;
            if let Some((stored_key, current)) = self
                .entries
                .get_key_value(key.as_ref())
                .map(|(stored, value)| (Arc::clone(stored), value.observed_at))
            {
                if current <= observed_at {
                    if let Some(value) = self.entries.get_mut(key.as_ref()) {
                        value.domain.clone_from(&observation.domain);
                        value.observed_at = observed_at;
                    }
                    if dns_bucket_key(current) != dns_bucket_key(observed_at) {
                        self.remove_bucket_entry(&stored_key, current);
                        self.buckets
                            .entry(dns_bucket_key(observed_at))
                            .or_default()
                            .push(stored_key);
                    }
                }
                continue;
            }
            let max_entries = self.max_entries.max(1);
            while self.entries.len() >= max_entries {
                let Some(evicted_at) = self.evict_oldest() else {
                    break;
                };
                self.evicted_until = Some(
                    self.evicted_until
                        .map_or(evicted_at.saturating_add(self.ttl_ms), |until| {
                            until.max(evicted_at.saturating_add(self.ttl_ms))
                        }),
                );
            }
            self.buckets
                .entry(dns_bucket_key(observed_at))
                .or_default()
                .push(Arc::clone(&key));
            self.entries.insert(
                key,
                DnsDomainValue {
                    domain: observation.domain.clone(),
                    observed_at,
                },
            );
        }
        let oldest = batch.sent_at.saturating_sub(self.ttl_ms);
        loop {
            let Some((&bucket_key, _)) = self.buckets.first_key_value() else {
                break;
            };
            let bucket_start = bucket_key.saturating_mul(DNS_BUCKET_MS);
            if bucket_start >= oldest {
                break;
            }
            let bucket_end = bucket_start.saturating_add(DNS_BUCKET_MS);
            if bucket_end <= oldest {
                let Some(expired) = self.buckets.remove(&bucket_key) else {
                    break;
                };
                for key in expired {
                    if self.entries.remove(key.as_ref()).is_some() {
                        self.expirations = self.expirations.saturating_add(1);
                    }
                }
            } else {
                let Some(bucket) = self.buckets.get_mut(&bucket_key) else {
                    break;
                };
                let mut retained = Vec::with_capacity(bucket.len());
                for key in bucket.drain(..) {
                    if self
                        .entries
                        .get(key.as_ref())
                        .is_some_and(|value| value.observed_at < oldest)
                    {
                        if self.entries.remove(key.as_ref()).is_some() {
                            self.expirations = self.expirations.saturating_add(1);
                        }
                    } else {
                        retained.push(key);
                    }
                }
                if retained.is_empty() {
                    self.buckets.remove(&bucket_key);
                } else {
                    *bucket = retained;
                }
                break;
            }
        }
        self.oldest_observed_at = self.oldest_entry_timestamp();
        if self
            .evicted_until
            .is_some_and(|until| batch.sent_at > until)
        {
            self.evicted_until = None;
        }
    }

    pub(crate) fn has_live_evicted_history(&self) -> bool {
        self.evicted_until.is_some()
    }

    #[cfg(feature = "memory-sim")]
    pub(crate) fn memprobe_counters(&self) -> (u64, u64) {
        (self.evictions, self.expirations)
    }

    #[cfg(feature = "memory-sim")]
    pub(crate) fn memprobe_bytes(&self) -> u64 {
        let mut bytes = self.entries.capacity()
            * (std::mem::size_of::<(Arc<DnsDomainKey>, DnsDomainValue)>() + 1);
        bytes += self
            .buckets
            .len()
            .saturating_mul(std::mem::size_of::<(u64, Vec<Arc<DnsDomainKey>>)>() + 24);
        for bucket in self.buckets.values() {
            bytes = bytes.saturating_add(
                bucket
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Arc<DnsDomainKey>>()),
            );
        }
        for (key, value) in &self.entries {
            bytes = bytes
                .saturating_add(16 + std::mem::size_of::<DnsDomainKey>())
                .saturating_add(key.gateway_id.len())
                .saturating_add(key.client_ip.capacity())
                .saturating_add(key.answer_ip.capacity())
                .saturating_add(value.domain.capacity());
        }
        bytes as u64
    }

    pub(crate) fn resolve(
        &self,
        gateway_id: &str,
        client_ip: &[u8],
        answer_ip: &[u8],
        at_ms: u64,
    ) -> Option<&str> {
        self.entries
            .get(&DnsDomainKey {
                gateway_id: Arc::from(gateway_id),
                client_ip: client_ip.to_vec(),
                answer_ip: answer_ip.to_vec(),
            })
            .filter(|value| {
                value.observed_at <= at_ms && at_ms.saturating_sub(value.observed_at) <= self.ttl_ms
            })
            .map(|value| value.domain.as_str())
    }
}

impl Default for ServiceBindingCache {
    fn default() -> Self {
        let ttl_seconds = env::var("NETQMON_SERVICE_BINDING_TTL_SECONDS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(900);
        let max_entries = env::var("NETQMON_SERVICE_BINDING_MAX_ENTRIES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(4_096);
        Self {
            entries: HashMap::new(),
            generation: None,
            ttl_ms: ttl_seconds.saturating_mul(1_000),
            max_entries,
        }
    }
}

impl ServiceBindingCache {
    pub(crate) fn observe_generation(&mut self, ctx: Option<&RuleContext>) {
        let Some(ctx) = ctx else { return };
        let next = CacheGeneration::from_context(ctx);
        if self.generation.as_ref() != Some(&next) {
            self.entries.clear();
            self.generation = Some(next);
        }
    }

    pub(crate) fn expire(&mut self, observed_at: u64) {
        if !self.entries.is_empty() {
            self.entries
                .retain(|_, binding| binding.expires_at > observed_at);
        }
    }

    pub(crate) fn apply(
        &mut self,
        key: ServiceBindingKey,
        _client_ip: Option<IpAddr>,
        observed_at: u64,
        attribution: &mut FlowAttribution,
    ) {
        let strong_self_host = attribution.application_id != "unknown"
            && attribution.application_confidence >= 0.9
            && attribution_has_evidence(attribution, "self_host_application");
        // HTTP(S) reverse proxies commonly multiplex many applications on one
        // socket, so they are never eligible for endpoint-wide reuse.
        let multiplexed_port = matches!(key.port, 80 | 443);
        if strong_self_host && !multiplexed_port {
            if self.entries.get(&key).is_some_and(|binding| {
                binding.expires_at > observed_at
                    && binding.attribution.application_id != attribution.application_id
            }) {
                self.entries.remove(&key);
                return;
            }
            let source = attribution
                .reason
                .split_once(':')
                .map_or("classifier", |(source, _)| source)
                .to_owned();
            self.entries.insert(
                key,
                ServiceBinding {
                    attribution: attribution.clone(),
                    source,
                    last_seen: observed_at,
                    expires_at: observed_at.saturating_add(self.ttl_ms),
                },
            );
            self.enforce_bound();
            return;
        }
        if attribution.application_confidence >= 0.9 || multiplexed_port {
            return;
        }
        if self
            .entries
            .get(&key)
            .is_some_and(|binding| binding.expires_at <= observed_at)
        {
            self.entries.remove(&key);
            return;
        }
        let Some(binding) = self.entries.get_mut(&key) else {
            return;
        };
        let domain = attribution.domain.clone();
        let mut bound = binding.attribution.clone();
        bound.domain = domain;
        bound.reason = format!(
            "service_binding:{}:{}/{}",
            key.ip,
            if key.protocol == 17 { "udp" } else { "tcp" },
            key.port
        );
        bound.evidence_json = append_evidence(
            &bound.evidence_json,
            json!({
                "type": "service_binding",
                "value": format!("{}:{}/{}", key.ip, key.protocol, key.port),
                "source": binding.source,
                "weight": bound.application_confidence,
                "last_seen": binding.last_seen,
                "expires_at": binding.expires_at,
            }),
        );
        *attribution = bound;
        binding.last_seen = observed_at;
        binding.expires_at = observed_at.saturating_add(self.ttl_ms);
    }

    pub(crate) fn enforce_bound(&mut self) {
        while self.entries.len() > self.max_entries {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, binding)| binding.last_seen)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }
}

pub(crate) fn attribution_has_evidence(attribution: &FlowAttribution, evidence_type: &str) -> bool {
    if !attribution.evidence_json.contains(evidence_type) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(&attribution.evidence_json)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("type").and_then(|value| value.as_str()) == Some(evidence_type)
            })
        })
}

pub(crate) fn append_evidence(existing: &str, evidence: serde_json::Value) -> String {
    let mut items = serde_json::from_str::<Vec<serde_json::Value>>(existing).unwrap_or_default();
    items.push(evidence);
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_owned())
}
