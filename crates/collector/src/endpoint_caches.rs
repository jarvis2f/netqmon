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

/// Short-lived DNS history used only when an encrypted flow has no usable SNI.
///
/// A DNS answer may expire while a QUIC/TLS connection keeps its endpoint
/// alive. Keeping the exact client/answer pair briefly gives the classifier a
/// real domain without falling back to an IP-prefix or CDN-wide guess.
#[derive(Debug)]
pub(crate) struct DnsDomainCache {
    pub(crate) entries: HashMap<DnsDomainKey, DnsDomainValue>,
    pub(crate) ttl_ms: u64,
    pub(crate) max_entries: usize,
    // Highest observation time removed under capacity pressure. While this
    // window may still be live, cache misses must consult persisted history.
    pub(crate) evicted_until: Option<u64>,
    // A conservative lower bound. Updating the oldest entry can leave it
    // stale, but it must never exceed any live entry's observed_at.
    pub(crate) oldest_observed_at: Option<u64>,
}

impl Default for DnsDomainCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            ttl_ms: 6 * 60 * 60 * 1_000,
            max_entries: DNS_DOMAIN_CACHE_MAX_ENTRIES,
            evicted_until: None,
            oldest_observed_at: None,
        }
    }
}

impl DnsDomainCache {
    pub(crate) fn observe(&mut self, batch: &TelemetryBatch) {
        let mut gateway_id: Option<Arc<str>> = None;
        for observation in &batch.dns_observations {
            if observation.domain.is_empty() || observation.answer_ip.is_empty() {
                continue;
            }
            // Every DNS observation in a batch belongs to the same Gateway.
            // Share that identifier across its cache keys instead of
            // allocating one owned String per client/answer pair. Allocate
            // lazily because most telemetry batches have no DNS observations.
            let gateway_id =
                Arc::clone(gateway_id.get_or_insert_with(|| Arc::from(batch.gateway_id.as_str())));
            let key = DnsDomainKey {
                gateway_id,
                client_ip: observation.client_ip.clone(),
                answer_ip: observation.answer_ip.clone(),
            };
            let observed_at = observation.observed_at_unix_ms;
            match self.entries.get_mut(&key) {
                Some(value) if value.observed_at <= observed_at => {
                    value.domain.clone_from(&observation.domain);
                    value.observed_at = observed_at;
                }
                Some(_) => {}
                None => {
                    let max_entries = self.max_entries.max(1);
                    if self.entries.len() >= max_entries
                        && let Some((evicted, evicted_at)) = self
                            .entries
                            .iter()
                            .next()
                            .map(|(key, value)| (key.clone(), value.observed_at))
                    {
                        self.entries.remove(&evicted);
                        self.evicted_until = Some(
                            self.evicted_until
                                .map_or(evicted_at.saturating_add(self.ttl_ms), |until| {
                                    until.max(evicted_at.saturating_add(self.ttl_ms))
                                }),
                        );
                    }
                    self.oldest_observed_at = Some(
                        self.oldest_observed_at
                            .map_or(observed_at, |oldest| oldest.min(observed_at)),
                    );
                    self.entries.insert(
                        key,
                        DnsDomainValue {
                            domain: observation.domain.clone(),
                            observed_at,
                        },
                    );
                }
            }
        }
        let oldest = batch.sent_at.saturating_sub(self.ttl_ms);
        if self.oldest_observed_at.is_some_and(|seen| seen < oldest) {
            let mut next_oldest: Option<u64> = None;
            self.entries.retain(|_, value| {
                if value.observed_at < oldest {
                    return false;
                }
                next_oldest =
                    Some(next_oldest.map_or(value.observed_at, |seen| seen.min(value.observed_at)));
                true
            });
            self.oldest_observed_at = next_oldest;
        }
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

    pub(crate) fn apply(
        &mut self,
        key: ServiceBindingKey,
        _client_ip: Option<IpAddr>,
        observed_at: u64,
        attribution: &mut FlowAttribution,
    ) {
        self.entries
            .retain(|_, binding| binding.expires_at > observed_at);
        let strong_self_host = attribution.application_id != "unknown"
            && attribution.application_confidence >= 0.9
            && attribution_has_evidence(attribution, "self_host_application");
        // HTTP(S) reverse proxies commonly multiplex many applications on one
        // socket, so they are never eligible for endpoint-wide reuse.
        let multiplexed_port = matches!(key.port, 80 | 443);
        if strong_self_host && !multiplexed_port {
            if self.entries.get(&key).is_some_and(|binding| {
                binding.attribution.application_id != attribution.application_id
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
