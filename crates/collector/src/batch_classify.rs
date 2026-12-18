use crate::*;
use netqmon_storage::normalize_domain;

const MAX_REJECTED_DOMAIN_EVIDENCE_CHARS: usize = 253;

/// One rejected domain candidate, kept as bounded classification evidence.
#[derive(Clone)]
struct RejectedDomain {
    source: &'static str,
    value: String,
}

fn record_rejected_domain(list: &mut Vec<RejectedDomain>, source: &'static str, raw: &str) {
    let value: String = raw
        .trim()
        .chars()
        .take(MAX_REJECTED_DOMAIN_EVIDENCE_CHARS)
        .collect();
    if value.is_empty()
        || list
            .iter()
            .any(|entry| entry.source == source && entry.value == value)
    {
        return;
    }
    list.push(RejectedDomain { source, value });
}

fn normalize_domain_candidate(
    rejected: &mut Vec<RejectedDomain>,
    source: &'static str,
    raw: Option<String>,
) -> Option<String> {
    let raw = raw?;
    if let Some(domain) = normalize_domain(&raw) {
        Some(domain)
    } else {
        record_rejected_domain(rejected, source, &raw);
        None
    }
}

/// Canonicalize a resolver result while keeping an invalid raw value available
/// for classification evidence. Callers that persist or display the value run
/// `normalize_domain` again, so the raw value never becomes a stored domain.
fn canonical_or_raw(value: String) -> String {
    normalize_domain(&value).unwrap_or(value)
}

#[allow(clippy::too_many_lines)]
#[cfg(test)]
pub(crate) fn classify_batch(
    storage: &Storage,
    classifier: &ClassifierHandle,
    geo_provider: &dyn GeoProvider,
    service_bindings: &mut ServiceBindingCache,
    dns_domains: &DnsDomainCache,
    favicon_endpoints: &mut FaviconEndpointCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    fail_open_on_classifier_error: bool,
) -> Result<Vec<FlowAttribution>, TelemetryIngestError> {
    let domains = resolve_batch_domains(storage, batch)?;
    classify_resolved_batch(
        classifier,
        geo_provider,
        service_bindings,
        dns_domains,
        favicon_endpoints,
        batch,
        analyses,
        fail_open_on_classifier_error,
        &domains,
        &vec![None; batch.flows.len()],
        None,
    )
}

pub(crate) fn resolve_batch_domains(
    storage: &Storage,
    batch: &TelemetryBatch,
) -> Result<Vec<Option<String>>, StorageError> {
    if batch.flows.is_empty() {
        return Ok(Vec::new());
    }
    let index = BatchDnsIndex::new(batch);
    let min_at = batch
        .flows
        .iter()
        .map(|flow| {
            if flow.last_seen_unix_ms == 0 {
                batch.sent_at
            } else {
                flow.last_seen_unix_ms
            }
        })
        .min()
        .unwrap_or(batch.sent_at);
    let has_storage_dns = storage.has_live_dns_observations(min_at)?;
    // Batch observation reuse is keyed by the flow timestamp, so it only helps
    // repeated flow identities inside one batch. Keep it for the storage
    // fallback only; the in-batch index answers the common case first.
    let mut cached: HashMap<_, Option<String>> = HashMap::new();
    batch
        .flows
        .iter()
        .map(|flow| {
            let at = if flow.last_seen_unix_ms == 0 {
                batch.sent_at
            } else {
                flow.last_seen_unix_ms
            };
            if let Some(domain) = index.resolve(&flow.client_ip, &flow.remote_ip, at) {
                return Ok(Some(canonical_or_raw(domain.to_owned())));
            }
            if !has_storage_dns {
                return Ok(None);
            }
            let key = (&flow.client_ip, &flow.remote_ip, at);
            if let Some(domain) = cached.get(&key) {
                return Ok(domain.clone());
            }
            let domain = storage
                .resolve_domain(&batch.gateway_id, &flow.client_ip, &flow.remote_ip, at)?
                .map(canonical_or_raw);
            cached.insert(key, domain.clone());
            Ok(domain)
        })
        .collect()
}

pub(crate) fn resolve_evicted_dns_domains(
    storage: &Storage,
    dns_domains: &DnsDomainCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    domains: &[Option<String>],
) -> Result<Vec<Option<String>>, StorageError> {
    let mut result = vec![None; batch.flows.len()];
    if !dns_domains.has_live_evicted_history() {
        return Ok(result);
    }
    let mut flow_lookup_ids = vec![None; batch.flows.len()];
    let mut lookup_ids: HashMap<(Vec<u8>, Vec<u8>, u64, u64), usize> = HashMap::new();
    let mut lookups = Vec::new();
    for (index, flow) in batch.flows.iter().enumerate() {
        if domains
            .get(index)
            .and_then(Option::as_deref)
            .and_then(normalize_domain)
            .is_some()
        {
            continue;
        }
        let dpi_result = analyses
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|analysis| analysis.dpi.as_ref());
        if dpi_result
            .and_then(|dpi| dpi.metadata.get("hostname"))
            .and_then(|hostname| normalize_domain(hostname))
            .is_some()
        {
            continue;
        }
        let encrypted = dpi_result
            .is_some_and(|dpi| matches!(dpi.protocol.as_str(), "tls" | "quic"))
            || (flow.protocol == 17 && flow.remote_port == 443);
        if !encrypted
            || dns_domains
                .resolve(
                    &batch.gateway_id,
                    &flow.client_ip,
                    &flow.remote_ip,
                    if flow.last_seen_unix_ms == 0 {
                        batch.sent_at
                    } else {
                        flow.last_seen_unix_ms
                    },
                )
                .and_then(normalize_domain)
                .is_some()
        {
            continue;
        }
        let at_ms = if flow.last_seen_unix_ms == 0 {
            batch.sent_at
        } else {
            flow.last_seen_unix_ms
        };
        let not_before_ms = at_ms
            .saturating_sub(dns_domains.ttl_ms)
            .max(batch.sent_at.saturating_sub(dns_domains.ttl_ms));
        let key = (
            flow.client_ip.clone(),
            flow.remote_ip.clone(),
            at_ms,
            not_before_ms,
        );
        let lookup_id = if let Some(lookup_id) = lookup_ids.get(&key).copied() {
            lookup_id
        } else {
            let lookup_id = lookups.len();
            lookups.push(RecentDomainLookup {
                client_ip: &flow.client_ip,
                answer_ip: &flow.remote_ip,
                at_ms,
                not_before_ms,
            });
            lookup_ids.insert(key, lookup_id);
            lookup_id
        };
        flow_lookup_ids[index] = Some(lookup_id);
    }
    if lookups.is_empty() {
        return Ok(result);
    }

    let mut wanted_endpoints: HashSet<(Vec<u8>, Vec<u8>)> = lookups
        .iter()
        .map(|lookup| (lookup.client_ip.to_vec(), lookup.answer_ip.to_vec()))
        .collect();
    let mut batch_observations: HashMap<(Vec<u8>, Vec<u8>), Vec<(u64, usize)>> =
        HashMap::with_capacity(wanted_endpoints.len());
    for (index, observation) in batch.dns_observations.iter().enumerate() {
        let endpoint = (observation.client_ip.clone(), observation.answer_ip.clone());
        if !observation.domain.is_empty()
            && !observation.answer_ip.is_empty()
            && (wanted_endpoints.contains(&endpoint) || batch_observations.contains_key(&endpoint))
        {
            wanted_endpoints.remove(&endpoint);
            batch_observations
                .entry(endpoint)
                .or_default()
                .push((observation.observed_at_unix_ms, index));
        }
    }
    for observations in batch_observations.values_mut() {
        observations.sort_unstable_by(|(left_at, left_index), (right_at, right_index)| {
            right_at
                .cmp(left_at)
                .then_with(|| right_index.cmp(left_index))
        });
    }

    let recent_domains = storage.resolve_recent_domains(&batch.gateway_id, &lookups)?;
    for (index, lookup_id) in flow_lookup_ids.into_iter().enumerate() {
        let Some(lookup_id) = lookup_id else {
            continue;
        };
        let lookup = &lookups[lookup_id];
        let endpoint = (lookup.client_ip.to_vec(), lookup.answer_ip.to_vec());
        let batch_recent = batch_observations.get(&endpoint).and_then(|observations| {
            let observation_index =
                observations.partition_point(|(observed_at, _)| *observed_at > lookup.at_ms);
            observations
                .get(observation_index)
                .and_then(|(observed_at, index)| {
                    (*observed_at >= lookup.not_before_ms)
                        .then(|| (batch.dns_observations[*index].domain.clone(), *observed_at))
                })
        });
        let stored_recent = recent_domains[lookup_id].clone();
        result[index] = match (stored_recent, batch_recent) {
            (Some(stored), Some(current)) if current.1 >= stored.1 => Some(current.0),
            (Some(stored), _) => Some(stored.0),
            (None, Some(current)) => Some(current.0),
            (None, None) => None,
        }
        .map(canonical_or_raw);
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn classify_resolved_batch(
    classifier: &ClassifierHandle,
    geo_provider: &dyn GeoProvider,
    service_bindings: &mut ServiceBindingCache,
    dns_domains: &DnsDomainCache,
    favicon_endpoints: &mut FaviconEndpointCache,
    batch: &TelemetryBatch,
    analyses: &[Option<dpi::SampleAnalysis>],
    fail_open_on_classifier_error: bool,
    domains: &[Option<String>],
    recent_dns_domains: &[Option<String>],
    mut classification_cache: Option<&mut ClassificationCache>,
) -> Result<Vec<FlowAttribution>, TelemetryIngestError> {
    // Requires classifierd with `classify_batch_v2` (`domain_only`) capability
    // (paired release with netqmon-cloud; no runtime downgrade). Calls `classify_many` /
    // `classify_requests`, which chunk batches exceeding 1024 entries into
    // 1024-entry IPC requests to match classifierd's `MAX_BATCH_ENTRIES`.
    let flow_count = batch.flows.len();
    if flow_count == 0 {
        return Ok(Vec::new());
    }

    let remote_asns = lookup_batch_remote_asns(geo_provider, batch);
    let mut observed_at = Vec::with_capacity(flow_count);
    let mut resolved_domains = Vec::with_capacity(flow_count);
    let mut hostnames: Vec<Option<String>> = Vec::with_capacity(flow_count);
    let mut rejected_domains: Vec<Vec<RejectedDomain>> =
        (0..flow_count).map(|_| Vec::new()).collect();
    let mut dpi_results = Vec::with_capacity(flow_count);
    let mut signature_matches_per_flow = Vec::with_capacity(flow_count);
    let mut ambiguous_signature_ids_per_flow = Vec::with_capacity(flow_count);
    let mut remote_ips = Vec::with_capacity(flow_count);

    for (index, flow) in batch.flows.iter().enumerate() {
        let flow_observed_at = if flow.last_seen_unix_ms == 0 {
            batch.sent_at
        } else {
            flow.last_seen_unix_ms
        };
        observed_at.push(flow_observed_at);

        let dpi_result = analyses
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|analysis| analysis.dpi.as_ref());
        dpi_results.push(dpi_result);

        let signature_matches = analyses
            .get(index)
            .and_then(Option::as_ref)
            .map(|analysis| analysis.signatures.clone())
            .unwrap_or_default();
        ambiguous_signature_ids_per_flow
            .push(ambiguous_signature_application_ids(&signature_matches));
        signature_matches_per_flow.push(signature_matches);

        // Every domain source flows through `normalize_domain`: DNS answers,
        // evicted-history DNS, the nDPI hostname and the SNI hostname selected
        // below. Rejected values are kept as bounded classification evidence
        // instead of being used as a domain or dropped silently.
        let hostname = if let Some(raw) = dpi_result
            .and_then(|result| result.metadata.get("hostname"))
            .map(String::as_str)
            .filter(|host| !host.is_empty())
        {
            if let Some(hostname) = normalize_domain(raw) {
                Some(hostname)
            } else {
                record_rejected_domain(&mut rejected_domains[index], "dpi_hostname", raw);
                None
            }
        } else {
            None
        };
        hostnames.push(hostname);

        let mut domain = normalize_domain_candidate(
            &mut rejected_domains[index],
            "dns",
            domains.get(index).cloned().flatten(),
        );
        if domain.is_none() {
            domain.clone_from(&hostnames[index]);
        }
        if domain.is_none() {
            let encrypted = dpi_result
                .is_some_and(|result| matches!(result.protocol.as_str(), "tls" | "quic"))
                || (flow.protocol == 17 && flow.remote_port == 443);
            if encrypted {
                if domain.is_none() {
                    domain = normalize_domain_candidate(
                        &mut rejected_domains[index],
                        "dns",
                        dns_domains
                            .resolve(
                                &batch.gateway_id,
                                &flow.client_ip,
                                &flow.remote_ip,
                                flow_observed_at,
                            )
                            .map(str::to_owned),
                    );
                }
                if domain.is_none() {
                    domain = normalize_domain_candidate(
                        &mut rejected_domains[index],
                        "dns_evicted",
                        recent_dns_domains.get(index).cloned().flatten(),
                    );
                }
            }
        }
        resolved_domains.push(domain);
        remote_ips.push(decode_ip(&flow.remote_ip));
    }

    let mut inputs: Vec<Option<ClassificationInput<'_>>> = Vec::with_capacity(flow_count);
    let mut cache_keys: Vec<Option<ClassificationKey>> = vec![None; flow_count];
    let mut live: Vec<usize> = Vec::with_capacity(flow_count);
    let mut live_by_key: HashMap<ClassificationKey, usize> = HashMap::new();
    let mut live_duplicates: Vec<(usize, usize)> = Vec::new();
    let mut classifications = vec![ClassificationResult::default(); flow_count];
    let mut classifier_available = vec![false; flow_count];
    let mut use_hostname = vec![false; flow_count];
    let mut cache_hits = 0;
    let mut hit_generation = None;
    let lookup_at = classification_cache.as_ref().map(|cache| cache.now());
    if let Some(cache) = classification_cache.as_deref_mut() {
        cache.observe_generation(classifier.rule_context().as_ref());
    }

    for index in 0..flow_count {
        let Some(remote_ip) = remote_ips[index] else {
            inputs.push(None);
            continue;
        };
        let flow = &batch.flows[index];
        let dpi_result = dpi_results[index];
        let input = ClassificationInput {
            domain: resolved_domains[index].as_deref(),
            remote_ip,
            remote_asn: remote_asns
                .get(&remote_ip)
                .copied()
                .and_then(BatchAsnLookup::asn),
            remote_port: u16::try_from(flow.remote_port).unwrap_or(0),
            protocol: u8::try_from(flow.protocol).unwrap_or(0),
            dpi: dpi_result.map(|result| DpiEvidence {
                protocol: &result.protocol,
                application_protocol: result
                    .metadata
                    .get("application_protocol")
                    .map(String::as_str),
                source: &result.source,
                confidence: result.confidence,
            }),
            signatures: signature_matches_per_flow[index].clone(),
        };
        let key = ClassificationKey::new(
            &input,
            domains.get(index).and_then(Option::as_deref),
            hostnames[index].as_deref(),
        );
        if let Some(cache) = classification_cache.as_deref_mut()
            && let Some((result, selected_hostname)) = cache.get(&key, classifier)
        {
            classifications[index] = result;
            use_hostname[index] = selected_hostname;
            cache_hits += 1;
            if hit_generation.is_none() {
                hit_generation = cache.generation();
            }
            inputs.push(None);
            continue;
        }
        if let Some(&representative) = live_by_key.get(&key) {
            live_duplicates.push((index, representative));
            inputs.push(None);
            continue;
        }
        live_by_key.insert(key.clone(), index);
        cache_keys[index] = Some(key);
        inputs.push(Some(input));
        live.push(index);
    }

    let mut batch_context = None;
    if !live.is_empty() {
        let round1_inputs: Vec<ClassificationInput<'_>> = live
            .iter()
            .map(|&index| inputs[index].clone().expect("live index has input"))
            .collect();
        let (results, context) = classifier.classify_many_with_context(&round1_inputs);
        batch_context = context;
        if !classifier.is_ready() && !fail_open_on_classifier_error {
            if let Some(error) = results
                .iter()
                .find_map(|result| result.as_ref().err().cloned())
            {
                let context = classifier.rule_context();
                service_bindings.observe_generation(context.as_ref());
                favicon_endpoints.observe_generation(context.as_ref());
                if let Some(cache) = classification_cache.as_deref_mut() {
                    cache.discard_hits(cache_hits);
                    cache.clear();
                    cache.observe_generation(context.as_ref());
                }
                return Err(TelemetryIngestError::ClassifierUnavailable(error));
            }
        }
        for (&index, result) in live.iter().zip(results) {
            match result {
                Ok(classification) => {
                    classifications[index] = classification;
                    classifier_available[index] = true;
                }
                Err(error) => {
                    if classifier.is_ready() {
                        tracing::warn!(
                            %error,
                            flow_index = index,
                            "classifier entry failed; flow attribution fails open"
                        );
                    } else {
                        tracing::debug!(%error, "classifier unavailable; flow attribution fails open");
                    }
                }
            }
        }
    }

    let mut host_candidates: Vec<(usize, &str)> = Vec::new();
    for index in 0..flow_count {
        if !classifier_available[index] {
            continue;
        }
        if let Some(hostname) = hostnames[index]
            .as_deref()
            .filter(|h| !h.is_empty() && resolved_domains[index].as_deref() != Some(*h))
        {
            host_candidates.push((index, hostname));
        }
    }

    if !host_candidates.is_empty() {
        let mut round2_requests = Vec::with_capacity(host_candidates.len() * 3);
        let mut round2_ids = Vec::with_capacity(host_candidates.len() * 3);
        for &(index, hostname) in &host_candidates {
            let base_input = inputs[index].as_ref().expect("available flow has input");
            let host_input = ClassificationInput {
                domain: Some(hostname),
                ..base_input.clone()
            };
            let dns_id = format!("{index}:dns");
            let host_id_key = format!("{index}:host_id");
            let host_key = format!("{index}:host");
            round2_requests.push(base_input.to_request(dns_id.clone(), true));
            round2_ids.push(dns_id);
            round2_requests.push(host_input.to_request(host_id_key.clone(), true));
            round2_ids.push(host_id_key);
            round2_requests.push(host_input.to_request(host_key.clone(), false));
            round2_ids.push(host_key);
        }

        let (round2_results, context) = classifier.classify_requests_with_context(round2_requests);
        if context != batch_context {
            batch_context = None;
        }
        #[derive(Default)]
        struct HostProbeResults {
            dns: Option<Result<ClassificationResult, String>>,
            host_id: Option<Result<ClassificationResult, String>>,
            host: Option<Result<ClassificationResult, String>>,
        }
        let mut by_flow: HashMap<usize, HostProbeResults> =
            HashMap::with_capacity(host_candidates.len());
        for (entry_id, result) in round2_ids.into_iter().zip(round2_results) {
            if let Some((prefix, kind)) = entry_id.split_once(':')
                && let Ok(index) = prefix.parse::<usize>()
            {
                let slot = by_flow.entry(index).or_default();
                match kind {
                    "dns" => slot.dns = Some(result),
                    "host_id" => slot.host_id = Some(result),
                    "host" => slot.host = Some(result),
                    _ => {}
                }
            }
        }

        for (index, _) in host_candidates {
            let Some(probe) = by_flow.remove(&index) else {
                classifier_available[index] = false;
                continue;
            };
            match (probe.dns, probe.host_id, probe.host) {
                (Some(Ok(dns_identity)), Some(Ok(host_identity)), Some(Ok(host_result))) => {
                    if dns_identity.application.is_none() && host_identity.application.is_some() {
                        classifications[index] = host_result;
                        use_hostname[index] = true;
                    }
                }
                (dns_res, host_id_res, host_res) => {
                    classifier_available[index] = false;
                    if let Some(Err(error)) = [dns_res, host_id_res, host_res]
                        .into_iter()
                        .flatten()
                        .find(|result| result.is_err())
                    {
                        tracing::warn!(
                            %error,
                            flow_index = index,
                            "classifier unavailable for DPI hostname; keeping first-round attribution"
                        );
                    }
                }
            }
        }
    }

    for (dup_index, rep_index) in live_duplicates {
        classifications[dup_index] = classifications[rep_index].clone();
        classifier_available[dup_index] = classifier_available[rep_index];
        use_hostname[dup_index] = use_hostname[rep_index];
    }

    let hits_still_valid = cache_hits == 0
        || classification_cache
            .as_deref_mut()
            .is_some_and(|cache| cache.validate_generation(classifier));
    let observed_context = classifier.rule_context();
    service_bindings.observe_generation(observed_context.as_ref());
    favicon_endpoints.observe_generation(observed_context.as_ref());
    if let (Some(cache), Some(now)) = (classification_cache, lookup_at) {
        let consistent_batch = live.is_empty() || batch_context == observed_context;
        let reuse_hits = hits_still_valid
            && consistent_batch
            && hit_generation
                .zip(observed_context.as_ref())
                .is_some_and(|(generation, context)| generation.matches_context(context));
        cache.observe_generation(observed_context.as_ref());
        if cache_hits > 0 && !reuse_hits {
            cache.discard_hits(cache_hits);
            cache.clear();
            return classify_resolved_batch(
                classifier,
                geo_provider,
                service_bindings,
                dns_domains,
                favicon_endpoints,
                batch,
                analyses,
                fail_open_on_classifier_error,
                domains,
                recent_dns_domains,
                None,
            );
        }
        if consistent_batch && batch_context.is_some() {
            for index in live {
                if classifier_available[index]
                    && let Some(key) = cache_keys[index].take()
                {
                    cache.insert(
                        key,
                        classifications[index].clone(),
                        use_hostname[index],
                        now,
                    );
                }
            }
        }
        tracing::trace!(stats = ?cache.stats(), "flow classification cache");
    }

    if let Some(&min_observed_at) = observed_at.iter().min() {
        service_bindings.expire(min_observed_at);
    }

    #[derive(serde::Serialize)]
    struct SerializedEvidence<'a> {
        #[serde(rename = "type")]
        evidence_type: &'a str,
        value: &'a str,
        source: &'a str,
        weight: f64,
    }

    let mut attributions = Vec::with_capacity(flow_count);
    for index in 0..flow_count {
        let domain = if use_hostname[index] {
            hostnames[index].clone()
        } else {
            resolved_domains[index].take()
        };
        let Some(remote_ip) = remote_ips[index] else {
            attributions.push(FlowAttribution {
                domain,
                ..FlowAttribution::default()
            });
            continue;
        };
        let flow = &batch.flows[index];
        let flow_observed_at = observed_at[index];
        let ambiguous_signature_ids = &ambiguous_signature_ids_per_flow[index];
        let ambiguous_signatures = !ambiguous_signature_ids.is_empty();
        let mut classification = std::mem::take(&mut classifications[index]);
        let ambiguous_application_cleared =
            ambiguous_signatures && clear_ambiguous_signature_application(&mut classification);
        let organization_id = classification
            .organization
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let organization_confidence = classification
            .organization
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let application_id = classification
            .application
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let application_confidence = classification
            .application
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let category_id = classification
            .traffic_class
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let traffic_role = classification
            .traffic_role
            .clone()
            .unwrap_or_else(|| "unknown".to_owned());
        let protocol_id = classification
            .protocol
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |value| value.id.clone());
        let protocol_confidence = classification
            .protocol
            .as_ref()
            .map_or(0.0, |value| value.confidence);
        let confidence = if application_id != "unknown" {
            application_confidence
        } else if protocol_id != "unknown" {
            protocol_confidence
        } else {
            organization_confidence
        };
        let evidence_json = if classification.evidence.is_empty() {
            "[]".to_owned()
        } else {
            let serialized: Vec<SerializedEvidence<'_>> = classification
                .evidence
                .iter()
                .map(|value| SerializedEvidence {
                    evidence_type: &value.evidence_type,
                    value: &value.value,
                    source: &value.source,
                    weight: value.weight,
                })
                .collect();
            serde_json::to_string(&serialized).unwrap_or_else(|_| "[]".to_owned())
        };
        let mut attribution = FlowAttribution {
            domain,
            organization_id,
            application_id,
            category_id,
            traffic_role,
            protocol_id,
            organization_confidence,
            application_confidence,
            protocol_confidence,
            confidence,
            reason: if ambiguous_application_cleared {
                format!(
                    "ambiguous_application_signatures:{}",
                    ambiguous_signature_ids.join(",")
                )
            } else {
                classification.evidence.first().map_or_else(
                    || "no matching rule".to_owned(),
                    |value| format!("{}:{}", value.evidence_type, value.value),
                )
            },
            evidence_json,
        };
        if ambiguous_application_cleared {
            attribution.evidence_json = append_evidence(
                &attribution.evidence_json,
                json!({
                    "type": "ambiguous_application_signatures",
                    "value": ambiguous_signature_ids,
                    "source": "payload_signature",
                    "weight": 0.0
                }),
            );
        }
        for rejected in &rejected_domains[index] {
            attribution.evidence_json = append_evidence(
                &attribution.evidence_json,
                json!({
                    "type": "rejected_domain",
                    "value": rejected.value,
                    "source": rejected.source,
                    "weight": 0.0
                }),
            );
        }
        let endpoint_key = ServiceBindingKey {
            ip: remote_ip,
            protocol: u8::try_from(flow.protocol).unwrap_or(0),
            port: u16::try_from(flow.remote_port).unwrap_or(0),
        };
        if attribution.application_id == "unknown" && !ambiguous_application_cleared {
            if let Some(identity) = favicon_endpoints.identity(&endpoint_key, flow_observed_at) {
                attribution
                    .organization_id
                    .clone_from(&identity.organization_id);
                attribution
                    .application_id
                    .clone_from(&identity.application_id);
                attribution.category_id.clone_from(&identity.traffic_class);
                attribution.traffic_role = "server".to_owned();
                attribution.organization_confidence = 1.0;
                attribution.application_confidence = 1.0;
                attribution.confidence = 1.0;
                attribution.reason = format!("favicon_sha256:{}", identity.application_id);
                attribution
                    .evidence_json
                    .clone_from(&identity.evidence_json);
            }
        }
        if !ambiguous_application_cleared {
            service_bindings.apply(
                endpoint_key,
                decode_ip(&flow.client_ip),
                flow_observed_at,
                &mut attribution,
            );
        }
        attributions.push(attribution);
    }

    if let Some(&max_observed_at) = observed_at.iter().max() {
        service_bindings.expire(max_observed_at);
    }

    Ok(attributions)
}

/// Whether ambiguous payload signatures should supersede an already selected
/// application. The classifier has already ranked its candidates (strong
/// domain > signature > weak domain > CIDR > ASN), so only a payload-signature
/// win or a low-confidence application may be cleared here.
fn ambiguous_signature_overrides_application(classification: &ClassificationResult) -> bool {
    let Some(application) = &classification.application else {
        // Keep marking already-unattributed flows as ambiguous so favicon and
        // service-binding fallbacks do not guess an application.
        return true;
    };
    if classification
        .evidence
        .iter()
        .any(|evidence| evidence.evidence_type == "payload_signature")
    {
        return true;
    }
    !application.confidence.is_finite()
        || application.confidence < MIN_UNAMBIGUOUS_SIGNATURE_CONFIDENCE
}

fn clear_ambiguous_signature_application(classification: &mut ClassificationResult) -> bool {
    if !ambiguous_signature_overrides_application(classification) {
        return false;
    }
    classification.application = None;
    classification.traffic_class = None;
    classification.traffic_role = None;
    classification.evidence.retain(|evidence| {
        !matches!(
            evidence.evidence_type.as_str(),
            "payload_signature" | "domain_application"
        )
    });
    true
}

pub(crate) fn ambiguous_signature_application_ids(
    signatures: &[dpi::SignatureApplicationMatch],
) -> Vec<String> {
    let mut ids = signatures
        .iter()
        .filter(|matched| {
            matched.confidence.is_finite()
                && matched.confidence >= MIN_UNAMBIGUOUS_SIGNATURE_CONFIDENCE
                && !matched.application_id.is_empty()
        })
        .map(|matched| matched.application_id.clone())
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ids.sort_unstable();
    if ids.len() > 1 { ids } else { Vec::new() }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum BatchAsnLookup {
    Found(u32),
    Missing,
    Failed,
}

impl BatchAsnLookup {
    pub(crate) const fn asn(self) -> Option<u32> {
        match self {
            Self::Found(asn) => Some(asn),
            Self::Missing | Self::Failed => None,
        }
    }
}

pub(crate) fn lookup_batch_remote_asns(
    geo_provider: &dyn GeoProvider,
    batch: &TelemetryBatch,
) -> HashMap<IpAddr, BatchAsnLookup> {
    if !geo_provider.is_enabled() {
        return HashMap::new();
    }

    let mut lookups = HashMap::new();
    for flow in &batch.flows {
        let Some(remote_ip) = decode_ip(&flow.remote_ip) else {
            continue;
        };
        if lookups.contains_key(&remote_ip) {
            continue;
        }
        let result = match geo_provider.lookup_asn(remote_ip) {
            Ok(Some(asn)) => BatchAsnLookup::Found(asn),
            Ok(None) => BatchAsnLookup::Missing,
            Err(error) => {
                tracing::debug!(%error, %remote_ip, "Geo ASN lookup skipped for classification");
                BatchAsnLookup::Failed
            }
        };
        lookups.insert(remote_ip, result);
    }
    lookups
}

/// Time spans during which one MAC owned one address inside a batch.
///
/// A device observation contributes `[last_seen - 300s, last_seen + 300s]` and a
/// flow contributes `[first_seen, last_seen]`, matching the windows the linear
/// implementation applied.
struct OwnerSpans<'a> {
    mac: &'a [u8],
    /// Sorted, non-overlapping inclusive spans.
    spans: Vec<(u64, u64)>,
}

impl OwnerSpans<'_> {
    fn covers(&self, at_ms: u64) -> bool {
        let next = self.spans.partition_point(|(start, _)| *start <= at_ms);
        next > 0 && self.spans[next - 1].1 >= at_ms
    }
}

/// Which device owned which address at a given time, built once per batch.
///
/// The linear implementation rescanned `device_observations` and `flows` for
/// every comparison. Addressing a batch of thousands of flows would then cost
/// `flows × observations × batch` even when the answer address was shared by
/// many clients, so ownership is resolved through this index instead.
struct OwnerIndex<'a> {
    by_ip: HashMap<&'a [u8], Vec<OwnerSpans<'a>>>,
}

fn is_owner_mac(mac: &[u8]) -> bool {
    mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|byte| *byte != 0)
}

/// Observation index entry: position in the batch plus the observation itself,
/// so equally recent answers keep the last-one-wins order of `max_by_key`.
type ObservationCandidates<'a> = Vec<(usize, &'a netqmon_protocol::v1::DnsObservation)>;

/// Collected ownership windows before they are merged per address.
type OwnerSpanMap<'a> = HashMap<&'a [u8], HashMap<&'a [u8], Vec<(u64, u64)>>>;

impl<'a> OwnerIndex<'a> {
    fn new(batch: &'a TelemetryBatch) -> Self {
        let mut spans: OwnerSpanMap<'a> = HashMap::new();
        let mut record = |ip: &'a [u8], mac: &'a [u8], start: u64, end: u64| {
            if !is_owner_mac(mac) || start > end {
                return;
            }
            spans
                .entry(ip)
                .or_default()
                .entry(mac)
                .or_default()
                .push((start, end));
        };
        for observation in &batch.device_observations {
            let seen = observation.last_seen_unix_ms;
            record(
                observation.ip.as_slice(),
                observation.mac.as_slice(),
                seen.saturating_sub(300_000),
                seen.saturating_add(300_000),
            );
        }
        for flow in &batch.flows {
            record(
                flow.client_ip.as_slice(),
                flow.client_mac.as_slice(),
                flow.first_seen_unix_ms,
                flow.last_seen_unix_ms,
            );
        }

        let by_ip = spans
            .into_iter()
            .map(|(ip, owners)| {
                let owners = owners
                    .into_iter()
                    .map(|(mac, mut spans)| {
                        spans.sort_unstable();
                        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
                        for (start, end) in spans {
                            match merged.last_mut() {
                                Some(previous) if start <= previous.1 => {
                                    previous.1 = previous.1.max(end);
                                }
                                _ => merged.push((start, end)),
                            }
                        }
                        OwnerSpans { mac, spans: merged }
                    })
                    .collect();
                (ip, owners)
            })
            .collect();
        Self { by_ip }
    }

    /// The single MAC that owns `ip` at `at_ms`, or `None` when the address has
    /// no owner or more than one owner (ambiguous ownership never links flows).
    fn owner(&self, ip: &[u8], at_ms: u64) -> Option<&'a [u8]> {
        let mut owner = None;
        for entry in self.by_ip.get(ip)? {
            if !entry.covers(at_ms) {
                continue;
            }
            match owner {
                None => owner = Some(entry.mac),
                Some(current) if current == entry.mac => {}
                Some(_) => return None,
            }
        }
        owner
    }
}

/// In-batch DNS index.
///
/// Observations are addressable by `(client address, answer address)`, so a flow
/// only inspects observations made by itself or by its device's other addresses
/// instead of every observation that shares an answer address. Ownership is
/// resolved through [`OwnerIndex`], so no lookup scans the batch.
struct BatchDnsIndex<'a> {
    by_client_answer: HashMap<(&'a [u8], &'a [u8]), ObservationCandidates<'a>>,
    /// Clients that observed an answer address. The peer search walks whichever
    /// side is smaller, so a device with many temporary addresses does not make
    /// one lookup expensive.
    clients_by_answer: HashMap<&'a [u8], HashSet<&'a [u8]>>,
    owners: OwnerIndex<'a>,
    ips_by_owner: HashMap<&'a [u8], Vec<&'a [u8]>>,
}

impl<'a> BatchDnsIndex<'a> {
    fn new(batch: &'a TelemetryBatch) -> Self {
        let mut by_client_answer: HashMap<(&'a [u8], &'a [u8]), ObservationCandidates<'a>> =
            HashMap::with_capacity(batch.dns_observations.len());
        for (index, observation) in batch.dns_observations.iter().enumerate() {
            by_client_answer
                .entry((
                    observation.client_ip.as_slice(),
                    observation.answer_ip.as_slice(),
                ))
                .or_default()
                .push((index, observation));
        }
        let mut clients_by_answer: HashMap<&'a [u8], HashSet<&'a [u8]>> = HashMap::new();
        for observation in &batch.dns_observations {
            clients_by_answer
                .entry(observation.answer_ip.as_slice())
                .or_default()
                .insert(observation.client_ip.as_slice());
        }
        let owners = OwnerIndex::new(batch);
        let mut ips_by_owner: HashMap<&'a [u8], Vec<&'a [u8]>> = HashMap::new();
        for (ip, entries) in &owners.by_ip {
            for entry in entries {
                ips_by_owner.entry(entry.mac).or_default().push(*ip);
            }
        }
        Self {
            by_client_answer,
            clients_by_answer,
            owners,
            ips_by_owner,
        }
    }

    /// Latest unexpired in-batch observation for `(client_ip, answer_ip)`.
    fn latest(
        &self,
        client_ip: &'a [u8],
        answer_ip: &'a [u8],
        at_ms: u64,
    ) -> Option<(u64, usize, &'a str)> {
        let candidates = self.by_client_answer.get(&(client_ip, answer_ip))?;
        let mut best: Option<(u64, usize, &'a str)> = None;
        for (index, observation) in candidates {
            let observed_at = observation.observed_at_unix_ms;
            if observed_at > at_ms {
                continue;
            }
            let expires_at = observed_at
                .saturating_add(u64::from(observation.ttl_seconds).saturating_mul(1_000));
            if expires_at <= at_ms {
                continue;
            }
            // `max_by_key` keeps the last of equally recent observations.
            if best.is_none_or(|current| (observed_at, *index) >= (current.0, current.1)) {
                best = Some((observed_at, *index, observation.domain.as_str()));
            }
        }
        best
    }

    /// Latest unexpired in-batch observation that may answer this flow.
    ///
    /// A flow may also be answered by an observation for another address of the
    /// same device. Walk whichever side is smaller, the device's addresses or
    /// the clients that resolved this answer.
    fn resolve(&self, client_ip: &'a [u8], answer_ip: &'a [u8], at_ms: u64) -> Option<&'a str> {
        let mut best = self.latest(client_ip, answer_ip, at_ms);
        if let Some(mac) = self.owners.owner(client_ip, at_ms) {
            let peers: &[&'a [u8]] = self.ips_by_owner.get(mac).map_or(&[], Vec::as_slice);
            let clients = self.clients_by_answer.get(answer_ip);
            if clients.map_or(0, HashSet::len) < peers.len() {
                for peer in clients.into_iter().flatten() {
                    if *peer != client_ip && self.owners.owner(peer, at_ms) == Some(mac) {
                        self.merge_latest(&mut best, peer, answer_ip, at_ms);
                    }
                }
            } else {
                for peer in peers {
                    if *peer != client_ip && self.owners.owner(peer, at_ms) == Some(mac) {
                        self.merge_latest(&mut best, peer, answer_ip, at_ms);
                    }
                }
            }
        }
        best.map(|(_, _, domain)| domain)
    }

    fn merge_latest(
        &self,
        best: &mut Option<(u64, usize, &'a str)>,
        client_ip: &'a [u8],
        answer_ip: &'a [u8],
        at_ms: u64,
    ) {
        if let Some(candidate) = self.latest(client_ip, answer_ip, at_ms)
            && best.is_none_or(|current| (candidate.0, candidate.1) >= (current.0, current.1))
        {
            *best = Some(candidate);
        }
    }
}

#[cfg(test)]
pub(crate) fn resolve_batch_domain<'a>(
    batch: &'a TelemetryBatch,
    client_ip: &'a [u8],
    answer_ip: &'a [u8],
    at_ms: u64,
) -> Option<&'a str> {
    BatchDnsIndex::new(batch).resolve(client_ip, answer_ip, at_ms)
}

pub(crate) fn decode_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes {
        [a, b, c, d] => Some(Ipv4Addr::new(*a, *b, *c, *d).into()),
        bytes if bytes.len() == 16 => {
            let octets: [u8; 16] = bytes.try_into().ok()?;
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

pub(crate) fn is_private_endpoint(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.is_loopback(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unicast_link_local() || (ip.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::{
        ClassificationEvidence, EntityClassification, TrafficClassClassification,
    };
    use netqmon_protocol::v1::{DeviceObservation, DnsObservation, FlowDelta};

    fn classification_with_evidence(
        application: Option<(&str, f64)>,
        evidence_type: &str,
        evidence_value: &str,
        evidence_weight: f64,
    ) -> ClassificationResult {
        ClassificationResult {
            application: application.map(|(id, confidence)| EntityClassification {
                id: id.to_owned(),
                confidence,
            }),
            traffic_class: Some(TrafficClassClassification {
                id: "web".to_owned(),
                confidence: 1.0,
            }),
            evidence: vec![ClassificationEvidence {
                evidence_type: evidence_type.to_owned(),
                value: evidence_value.to_owned(),
                source: "test".to_owned(),
                weight: evidence_weight,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn ambiguous_signatures_do_not_clear_strong_domain_attribution() {
        let mut classification = classification_with_evidence(
            Some(("baidu-netdisk", 1.0)),
            "domain_suffix",
            "pan.baidu.com",
            1.0,
        );
        assert!(!clear_ambiguous_signature_application(&mut classification));
        assert_eq!(
            classification
                .application
                .as_ref()
                .map(|app| app.id.as_str()),
            Some("baidu-netdisk")
        );
        assert_eq!(
            classification
                .traffic_class
                .as_ref()
                .map(|class| class.id.as_str()),
            Some("web")
        );
        assert_eq!(classification.evidence.len(), 1);
    }

    #[test]
    fn ambiguous_signatures_do_not_clear_high_confidence_ndpi_attribution() {
        let mut classification = classification_with_evidence(
            Some(("youtube", 0.8)),
            "ndpi_application",
            "YouTube",
            0.8,
        );
        assert!(!clear_ambiguous_signature_application(&mut classification));
        assert_eq!(
            classification
                .application
                .as_ref()
                .map(|app| app.id.as_str()),
            Some("youtube")
        );
    }

    #[test]
    fn ambiguous_signatures_clear_payload_signature_attribution() {
        let mut classification = classification_with_evidence(
            Some(("netqmon_qos_test", 0.95)),
            "payload_signature",
            "netqmon_qos_test",
            0.95,
        );
        assert!(clear_ambiguous_signature_application(&mut classification));
        assert!(classification.application.is_none());
        assert!(classification.traffic_class.is_none());
        assert!(classification.traffic_role.is_none());
        assert!(classification.evidence.is_empty());
    }

    #[test]
    fn ambiguous_signatures_clear_low_confidence_application() {
        let mut classification = classification_with_evidence(
            Some(("weak-app", 0.79)),
            "domain_suffix",
            "weak.example.test",
            0.79,
        );
        assert!(clear_ambiguous_signature_application(&mut classification));
        assert!(classification.application.is_none());
        assert_eq!(classification.evidence.len(), 1);
        assert_eq!(classification.evidence[0].evidence_type, "domain_suffix");
    }

    #[test]
    fn ambiguous_signatures_mark_already_unattributed_flow() {
        let mut classification = ClassificationResult::default();
        assert!(clear_ambiguous_signature_application(&mut classification));
        assert!(classification.application.is_none());
    }

    /// Straightforward translation of the pre-index implementation: it is the
    /// semantic oracle for the indexed lookup.
    mod reference {
        use super::*;

        fn same_batch_device(
            batch: &TelemetryBatch,
            left: &[u8],
            right: &[u8],
            at_ms: u64,
        ) -> bool {
            let owners = |ip: &[u8]| {
                let mut macs = batch
                    .device_observations
                    .iter()
                    .filter(|item| {
                        item.ip == ip && item.last_seen_unix_ms.abs_diff(at_ms) <= 300_000
                    })
                    .map(|item| item.mac.as_slice())
                    .chain(
                        batch
                            .flows
                            .iter()
                            .filter(|flow| {
                                flow.client_ip == ip
                                    && flow.first_seen_unix_ms <= at_ms
                                    && flow.last_seen_unix_ms >= at_ms
                            })
                            .map(|flow| flow.client_mac.as_slice()),
                    )
                    .filter(|mac| {
                        mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|byte| *byte != 0)
                    })
                    .collect::<Vec<_>>();
                macs.sort_unstable();
                macs.dedup();
                (macs.len() == 1).then(|| macs[0])
            };
            owners(left).is_some_and(|mac| owners(right) == Some(mac))
        }

        pub(super) fn resolve_batch_domain<'a>(
            batch: &'a TelemetryBatch,
            client_ip: &[u8],
            answer_ip: &[u8],
            at_ms: u64,
        ) -> Option<&'a str> {
            batch
                .dns_observations
                .iter()
                .filter(|observation| {
                    (observation.client_ip == client_ip
                        || same_batch_device(batch, client_ip, &observation.client_ip, at_ms))
                        && observation.answer_ip == answer_ip
                        && observation.observed_at_unix_ms <= at_ms
                        && observation.observed_at_unix_ms.saturating_add(
                            u64::from(observation.ttl_seconds).saturating_mul(1_000),
                        ) > at_ms
                })
                .max_by_key(|observation| observation.observed_at_unix_ms)
                .map(|observation| observation.domain.as_str())
        }
    }

    fn dns_observation(client: &[u8], answer: &[u8], domain: &str, at_ms: u64) -> DnsObservation {
        DnsObservation {
            client_ip: client.to_vec(),
            answer_ip: answer.to_vec(),
            domain: domain.to_owned(),
            ttl_seconds: 60,
            observed_at_unix_ms: at_ms,
            ..Default::default()
        }
    }

    fn device(mac: &[u8], ip: &[u8], at_ms: u64) -> DeviceObservation {
        DeviceObservation {
            mac: mac.to_vec(),
            ip: ip.to_vec(),
            last_seen_unix_ms: at_ms,
            ..Default::default()
        }
    }

    fn flow(client: &[u8], remote: &[u8], mac: &[u8], first_ms: u64, last_ms: u64) -> FlowDelta {
        FlowDelta {
            client_ip: client.to_vec(),
            remote_ip: remote.to_vec(),
            client_mac: mac.to_vec(),
            first_seen_unix_ms: first_ms,
            last_seen_unix_ms: last_ms,
            ..Default::default()
        }
    }

    /// Cast-free index selection for the generated batches.
    fn pick(rng: u64, len: usize) -> usize {
        let len = u64::try_from(len).expect("test length fits in u64");
        usize::try_from(rng % len).expect("remainder fits in usize")
    }

    /// The indexed lookup must answer exactly like the linear scan for dual-stack
    /// devices, expired answers, ambiguous owners and equally recent answers.
    /// One index instance answers the whole matrix, as production does.
    #[test]
    fn batch_dns_index_matches_linear_reference() {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let v4 = [192, 0, 2, 10];
        let v6 = [0x20u8; 16];
        let shared = [192, 0, 2, 11];
        let answer = [198, 51, 100, 7];
        let other_answer = [198, 51, 100, 8];

        let batch = TelemetryBatch {
            sent_at: 1_000,
            device_observations: vec![
                device(&mac_a, &v4, 1_000),
                device(&mac_a, &v6, 1_000),
                // Two owners share one address, so it must never link devices.
                device(&mac_a, &shared, 1_000),
                device(&mac_b, &shared, 1_000),
            ],
            dns_observations: vec![
                dns_observation(&v6, &answer, "dual-stack.example.test", 1_000),
                dns_observation(&v4, &answer, "client.example.test", 2_000),
                dns_observation(&v4, &other_answer, "other.example.test", 1_000),
                dns_observation(&shared, &answer, "ambiguous.example.test", 1_000),
                // Equally recent answers: the last one wins, as `max_by_key` did.
                dns_observation(&v4, &answer, "tie-first.example.test", 3_000),
                dns_observation(&v4, &answer, "tie-last.example.test", 3_000),
            ],
            flows: vec![flow(&v4, &answer, &mac_a, 3_000, 3_000)],
            ..Default::default()
        };

        let index = BatchDnsIndex::new(&batch);
        let clients: [&[u8]; 3] = [&v4, &v6, &shared];
        let answers: [&[u8]; 3] = [&answer, &other_answer, &[203, 0, 113, 1]];
        for client in clients {
            for answer in answers {
                for at_ms in [0, 999, 1_000, 1_001, 2_500, 3_000, 50_000, 61_000, 361_000] {
                    assert_eq!(
                        reference::resolve_batch_domain(&batch, client, answer, at_ms),
                        index.resolve(client, answer, at_ms),
                        "client={client:?} answer={answer:?} at={at_ms}"
                    );
                }
            }
        }
    }

    /// Ownership may come from flows alone, from device observations alone, or
    /// from both; disagreement between the two must never link a device.
    #[test]
    fn batch_owner_resolution_matches_linear_reference() {
        let mac = [2, 0, 0, 0, 0, 7];
        let other_mac = [2, 0, 0, 0, 0, 8];
        let v4 = [192, 0, 2, 20];
        let v6 = [0x20u8; 16];
        let answer = [198, 51, 100, 9];

        // Owner evidence exists only in flows.
        let flows_only = TelemetryBatch {
            sent_at: 1_000,
            device_observations: vec![device(&mac, &v6, 1_000)],
            dns_observations: vec![dns_observation(&v6, &answer, "peer.example.test", 1_000)],
            flows: vec![flow(&v4, &answer, &mac, 900, 1_100)],
            ..Default::default()
        };
        assert_eq!(
            reference::resolve_batch_domain(&flows_only, &v4, &answer, 1_000),
            Some("peer.example.test")
        );
        assert_eq!(
            resolve_batch_domain(&flows_only, &v4, &answer, 1_000),
            Some("peer.example.test")
        );

        // Flows and device observations disagree about who owns the peer address.
        let mut conflicting = flows_only.clone();
        conflicting
            .flows
            .push(flow(&v6, &answer, &other_mac, 900, 1_100));
        for at_ms in [900, 1_000, 1_100, 1_200] {
            assert_eq!(
                reference::resolve_batch_domain(&conflicting, &v4, &answer, at_ms),
                resolve_batch_domain(&conflicting, &v4, &answer, at_ms),
                "at={at_ms}"
            );
        }
        assert_eq!(
            resolve_batch_domain(&conflicting, &v4, &answer, 1_000),
            None,
            "two owners on one address must never link"
        );

        // Invalid MACs are ignored whether they come from flows or observations.
        let mut invalid = TelemetryBatch {
            sent_at: 1_000,
            device_observations: vec![
                device(&[0, 0, 0, 0, 0, 0], &v6, 1_000),
                device(&[1, 0, 0, 0, 0, 1], &v6, 1_000),
                device(&[2, 0, 0, 0, 0], &v6, 1_000),
                device(&mac, &v6, 1_000),
            ],
            dns_observations: vec![dns_observation(&v6, &answer, "valid.example.test", 1_000)],
            flows: vec![flow(&v4, &answer, &mac, 900, 1_100)],
            ..Default::default()
        };
        assert_eq!(
            resolve_batch_domain(&invalid, &v4, &answer, 1_000),
            Some("valid.example.test")
        );
        invalid.flows.clear();
        assert_eq!(resolve_batch_domain(&invalid, &v4, &answer, 1_000), None);
    }

    /// A flow whose client address has no unique owner may still match an
    /// observation for its exact client address, even when another client's
    /// observation for the same answer address comes first.
    #[test]
    fn batch_dns_exact_client_match_survives_ownerless_candidates() {
        let me = [192, 0, 2, 30];
        let other = [192, 0, 2, 31];
        let answer = [198, 51, 100, 10];
        let batch = TelemetryBatch {
            sent_at: 1_000,
            device_observations: Vec::new(),
            dns_observations: vec![
                dns_observation(&other, &answer, "other.example.test", 1_000),
                dns_observation(&me, &answer, "mine.example.test", 1_000),
            ],
            // An all-zero MAC never identifies an owner.
            flows: vec![flow(&me, &answer, &[0; 6], 900, 1_100)],
            ..Default::default()
        };
        assert_eq!(
            reference::resolve_batch_domain(&batch, &me, &answer, 1_000),
            Some("mine.example.test")
        );
        assert_eq!(
            resolve_batch_domain(&batch, &me, &answer, 1_000),
            Some("mine.example.test")
        );
    }

    /// A busy batch must not pay the old flow × observation cross product. With
    /// no observation answering any flow, resolution should not inspect device
    /// owners at all; the pre-index implementation needed tens of seconds here.
    #[test]
    fn batch_dns_resolution_does_not_scan_unrelated_answers() {
        let mut batch = TelemetryBatch {
            sent_at: 1_000,
            ..Default::default()
        };
        let bytes = |value: u16| value.to_be_bytes();
        for index in 0..2_000u16 {
            batch.flows.push(flow(
                &[10, 0, bytes(index)[0], bytes(index)[1]],
                &[172, 16, bytes(index)[0], bytes(index)[1]],
                &[2, 0, bytes(index)[0], bytes(index)[1], 0, 1],
                1_000,
                1_000,
            ));
        }
        for index in 0..200u16 {
            batch.dns_observations.push(dns_observation(
                &[10, 1, bytes(index)[0], bytes(index)[1]],
                &[192, 0, bytes(index)[0], bytes(index)[1]],
                "unrelated.example.test",
                1_000,
            ));
        }

        let started = std::time::Instant::now();
        let index = BatchDnsIndex::new(&batch);
        for flow in &batch.flows {
            assert_eq!(index.resolve(&flow.client_ip, &flow.remote_ip, 1_000), None);
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "in-batch DNS resolution regressed: {:?}",
            started.elapsed()
        );
    }

    /// A shared, popular answer address with observations from many clients and
    /// distinct flow timestamps is the case where a per-timestamp owner cache
    /// degenerates: every flow must resolve quickly by looking only at its own
    /// device's addresses.
    #[test]
    fn batch_dns_resolution_is_bounded_for_shared_answers() {
        const CLIENTS: u16 = 400;
        const FLOWS: u16 = 2_000;
        const OBSERVED_CLIENTS: u16 = 100;
        let hot = [203, 0, 113, 9];

        let mut batch = TelemetryBatch {
            sent_at: 1_000,
            ..Default::default()
        };
        let bytes = |value: u16| value.to_be_bytes();
        let v4 = |client: u16| vec![10, 1, bytes(client)[0], bytes(client)[1]];
        let v6 = |client: u16| {
            let mut ip = vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            ip.extend_from_slice(&bytes(client));
            ip
        };
        let mac = |client: u16| vec![2, 0, bytes(client)[0], bytes(client)[1], 0, 1];

        for client in 0..CLIENTS {
            batch
                .device_observations
                .push(device(&mac(client), &v4(client), 1_000));
            batch
                .device_observations
                .push(device(&mac(client), &v6(client), 1_000));
            if client < OBSERVED_CLIENTS {
                batch.dns_observations.push(dns_observation(
                    &v6(client),
                    &hot,
                    &format!("cdn-{client}.example.test"),
                    1_000,
                ));
            }
        }
        // Every flow targets the same popular address from the client's IPv4
        // address, and each flow carries its own observation timestamp.
        for index in 0..FLOWS {
            let client = index % CLIENTS;
            batch.flows.push(flow(
                &v4(client),
                &hot,
                &mac(client),
                1_000,
                1_000 + u64::from(index),
            ));
        }

        let started = std::time::Instant::now();
        let index = BatchDnsIndex::new(&batch);
        for flow in &batch.flows {
            let at_ms = flow.last_seen_unix_ms;
            let resolved = index.resolve(&flow.client_ip, &flow.remote_ip, at_ms);
            let client = u16::try_from(at_ms - 1_000).unwrap() % CLIENTS;
            if client < OBSERVED_CLIENTS {
                assert_eq!(
                    resolved,
                    Some(format!("cdn-{client}.example.test").as_str()),
                    "client={client} at={at_ms}"
                );
            } else {
                assert_eq!(resolved, None, "client={client} at={at_ms}");
            }
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "shared-answer DNS resolution regressed: {:?}",
            started.elapsed()
        );
    }

    /// Deterministic generated batches compared against the reference oracle:
    /// mixed owner evidence, duplicate and invalid MACs, shared answers, ties
    /// and expiries.
    #[test]
    fn batch_dns_index_matches_reference_on_generated_batches() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let clients = 8usize;
        let answers = [[198, 51, 100, 1], [198, 51, 100, 2], [198, 51, 100, 3]];
        let macs = [
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            [2, 0, 0, 0, 0, 3],
            [0, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 1],
        ];
        let client_ip = |client: usize, stack: usize| {
            vec![
                10,
                u8::try_from(client).expect("client fits in one octet"),
                u8::try_from(stack).expect("stack fits in one octet"),
                1,
            ]
        };
        let timestamps = [900u64, 1_000, 1_500, 3_000, 30_000, 300_000, 400_000];

        for _ in 0..12 {
            let mut batch = TelemetryBatch {
                sent_at: 1_000,
                ..Default::default()
            };
            for client in 0..clients {
                for stack in 0..2 {
                    let mac = macs[pick(next(), macs.len())];
                    batch.device_observations.push(device(
                        &mac,
                        &client_ip(client, stack),
                        timestamps[pick(next(), timestamps.len())],
                    ));
                }
            }
            for _ in 0..30 {
                let client = pick(next(), clients);
                let stack = pick(next(), 2);
                let answer = answers[pick(next(), answers.len())];
                let at_ms = timestamps[pick(next(), timestamps.len())];
                let mut observation = dns_observation(
                    &client_ip(client, stack),
                    &answer,
                    &format!("d{}.example.test", next() % 5),
                    at_ms,
                );
                observation.ttl_seconds = [60, 600, 3_600][pick(next(), 3)];
                batch.dns_observations.push(observation);
            }
            for _ in 0..10 {
                let client = pick(next(), clients);
                let stack = pick(next(), 2);
                let mac = macs[pick(next(), macs.len())];
                let first = timestamps[pick(next(), timestamps.len())];
                let last = first + (next() % 400_000);
                batch.flows.push(flow(
                    &client_ip(client, stack),
                    &answers[pick(next(), answers.len())],
                    &mac,
                    first,
                    last,
                ));
            }

            let index = BatchDnsIndex::new(&batch);
            let mut probe_clients: Vec<Vec<u8>> = (0..clients)
                .flat_map(|client| [client_ip(client, 0), client_ip(client, 1)])
                .collect();
            probe_clients.push(vec![10, 200, 0, 1]);
            for client in &probe_clients {
                for answer in &answers {
                    for at_ms in timestamps {
                        assert_eq!(
                            reference::resolve_batch_domain(&batch, client, answer, at_ms),
                            index.resolve(client, answer, at_ms),
                            "client={client:?} answer={answer:?} at={at_ms}"
                        );
                    }
                }
            }
        }
    }

    /// A device with many temporary addresses must not make one lookup walk all
    /// of them: the peer search switches to the clients that resolved the answer.
    #[test]
    fn batch_dns_peer_search_is_bounded_for_devices_with_many_addresses() {
        let mac = [2, 0, 0, 0, 0, 9];
        let other_mac = [2, 0, 0, 0, 0, 10];
        let answer = [198, 51, 100, 11];
        let bytes = |value: u16| value.to_be_bytes();
        let address = |index: u16| {
            let mut ip = vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            ip.extend_from_slice(&bytes(index));
            ip
        };
        let v4 = [10, 2, 0, 1];

        let mut batch = TelemetryBatch {
            sent_at: 1_000,
            ..Default::default()
        };
        batch.device_observations.push(device(&mac, &v4, 1_000));
        for index in 0..300u16 {
            batch
                .device_observations
                .push(device(&mac, &address(index), 1_000));
        }
        // Only two of the device's addresses resolved the answer address.
        batch.dns_observations.push(dns_observation(
            &address(10),
            &answer,
            "ten.example.test",
            1_000,
        ));
        batch.dns_observations.push(dns_observation(
            &address(20),
            &answer,
            "twenty.example.test",
            1_200,
        ));
        // A different device resolving the same answer must not leak in.
        batch
            .device_observations
            .push(device(&other_mac, &[10, 2, 0, 2], 1_000));
        batch.dns_observations.push(dns_observation(
            &[10, 2, 0, 2],
            &answer,
            "other-device.example.test",
            1_400,
        ));

        let mut flows = Vec::new();
        for index in 0..500u16 {
            flows.push(flow(&v4, &answer, &mac, 1_000, 1_000 + u64::from(index)));
        }
        batch.flows = flows;

        let started = std::time::Instant::now();
        let index = BatchDnsIndex::new(&batch);
        for flow in &batch.flows {
            let at_ms = flow.last_seen_unix_ms;
            let expected = if at_ms >= 1_200 {
                "twenty.example.test"
            } else {
                "ten.example.test"
            };
            assert_eq!(
                reference::resolve_batch_domain(&batch, &v4, &answer, at_ms),
                Some(expected)
            );
            assert_eq!(index.resolve(&v4, &answer, at_ms), Some(expected));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "many-address DNS resolution regressed: {:?}",
            started.elapsed()
        );
    }
}
