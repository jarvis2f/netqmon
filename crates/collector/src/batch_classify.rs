use crate::*;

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
            if let Some(domain) = resolve_batch_domain(batch, &flow.client_ip, &flow.remote_ip, at)
            {
                return Ok(Some(domain.to_owned()));
            }
            let key = (&flow.client_ip, &flow.remote_ip, at);
            if let Some(domain) = cached.get(&key) {
                return Ok(domain.clone());
            }
            let domain =
                storage.resolve_domain(&batch.gateway_id, &flow.client_ip, &flow.remote_ip, at)?;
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
        if domains.get(index).is_some_and(Option::is_some) {
            continue;
        }
        let dpi_result = analyses
            .get(index)
            .and_then(Option::as_ref)
            .and_then(|analysis| analysis.dpi.as_ref());
        if dpi_result
            .and_then(|dpi| dpi.metadata.get("hostname"))
            .is_some_and(|hostname| !hostname.is_empty())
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
        };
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
    // Requires classifierd protocol v2 with `domain_only` support (paired release
    // with netqmon-cloud; no runtime downgrade). Calls `classify_many` /
    // `classify_requests`, which chunk batches exceeding 1024 entries into
    // 1024-entry IPC requests to match classifierd's `MAX_BATCH_ENTRIES`.
    let flow_count = batch.flows.len();
    if flow_count == 0 {
        return Ok(Vec::new());
    }

    let remote_asns = lookup_batch_remote_asns(geo_provider, batch);
    let mut observed_at = Vec::with_capacity(flow_count);
    let mut resolved_domains = Vec::with_capacity(flow_count);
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

        let mut domain = domains.get(index).cloned().flatten();
        if domain.is_none() {
            domain = dpi_result
                .and_then(|r| r.metadata.get("hostname"))
                .filter(|host| !host.is_empty())
                .cloned();
        }
        if domain.is_none() {
            let encrypted = dpi_result
                .is_some_and(|result| matches!(result.protocol.as_str(), "tls" | "quic"))
                || (flow.protocol == 17 && flow.remote_port == 443);
            if encrypted {
                domain = dns_domains
                    .resolve(
                        &batch.gateway_id,
                        &flow.client_ip,
                        &flow.remote_ip,
                        flow_observed_at,
                    )
                    .map(str::to_owned)
                    .or_else(|| recent_dns_domains.get(index).cloned().flatten());
            }
        }
        resolved_domains.push(domain);
        remote_ips.push(decode_ip(&flow.remote_ip));
    }

    let hostnames: Vec<_> = dpi_results
        .iter()
        .map(|result| {
            result
                .and_then(|result| result.metadata.get("hostname"))
                .map(String::as_str)
        })
        .collect();
    let mut inputs: Vec<Option<ClassificationInput<'_>>> = Vec::with_capacity(flow_count);
    let mut cache_keys = vec![None; flow_count];
    let mut live: Vec<usize> = Vec::with_capacity(flow_count);
    let mut classifications = vec![ClassificationResult::default(); flow_count];
    let mut classifier_available = vec![false; flow_count];
    let mut use_hostname = vec![false; flow_count];
    let mut cache_hits = 0;
    let mut hit_generation = None;
    let lookup_at = classification_cache.as_ref().map(|cache| cache.now());
    let gateway_id = lookup_at.map(|_| Arc::<str>::from(batch.gateway_id.as_str()));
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
        if let (Some(cache), Some(gateway_id)) = (classification_cache.as_deref_mut(), &gateway_id)
        {
            cache_keys[index] = ClassificationKey::new(
                gateway_id,
                flow,
                &input,
                domains.get(index).and_then(|domain| domain.as_deref()),
                hostnames[index],
            );
            if let Some(key) = &cache_keys[index]
                && let Some((result, selected_hostname)) = cache.get(key, classifier)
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
        }
        inputs.push(Some(input));
        live.push(index);
    }

    // Round 1: batch the flows without a final cached classification.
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

    // Round 2: a DNS attribution can be a generic CDN name. Batch all SNI/Host
    // domain-only identity checks and host classifications into a single IPC
    // round (also chunked at 1024 entries when needed), retaining an already
    // matched DNS application.
    let mut host_candidates: Vec<(usize, &str)> = Vec::new();
    for index in 0..flow_count {
        if !classifier_available[index] {
            continue;
        }
        if let Some(hostname) = hostnames[index]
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

    // A long batch can cross the next probe deadline after looking up hits.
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
            // A miss can discover a generation change after this batch found
            // hits. Replay once without cache so those hits cannot escape.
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

    let mut attributions = Vec::with_capacity(flow_count);
    for index in 0..flow_count {
        let domain = if use_hostname[index] {
            hostnames[index].map(str::to_owned)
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
        // A single flow can contain multiplexed or colliding application
        // signatures. Choosing the classifier's highest-ranked match would
        // guess which application owns the whole flow, so leave it on the
        // client's default budget and avoid endpoint-cache attribution too.
        if ambiguous_signatures {
            classification.application = None;
            classification.traffic_class = None;
            classification.traffic_role = None;
            classification.evidence.retain(|evidence| {
                !matches!(
                    evidence.evidence_type.as_str(),
                    "payload_signature" | "domain_application"
                )
            });
        }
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
        let evidence_json = serde_json::to_string(
            &classification
                .evidence
                .iter()
                .map(|value| {
                    json!({
                        "type": value.evidence_type,
                        "value": value.value,
                        "source": value.source,
                        "weight": value.weight
                    })
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_else(|_| "[]".to_owned());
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
            reason: if ambiguous_signatures {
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
        if ambiguous_signatures {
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
        let endpoint_key = ServiceBindingKey {
            ip: remote_ip,
            protocol: u8::try_from(flow.protocol).unwrap_or(0),
            port: u16::try_from(flow.remote_port).unwrap_or(0),
        };
        if attribution.application_id == "unknown" && !ambiguous_signatures {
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
        if !ambiguous_signatures {
            service_bindings.apply(
                endpoint_key,
                decode_ip(&flow.client_ip),
                flow_observed_at,
                &mut attribution,
            );
        }
        attributions.push(attribution);
    }

    Ok(attributions)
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

/// Result of one Geo ASN lookup retained only for a single classification batch.
///
/// Keeping misses and failures distinct ensures a repeatedly observed address never
/// causes repeated provider work, even when its ASN cannot be supplied.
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
        let result = match geo_provider.lookup(remote_ip) {
            Ok(Some(record)) => record
                .asn
                .map_or(BatchAsnLookup::Missing, BatchAsnLookup::Found),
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

pub(crate) fn resolve_batch_domain<'a>(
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
                && observation
                    .observed_at_unix_ms
                    .saturating_add(u64::from(observation.ttl_seconds).saturating_mul(1_000))
                    > at_ms
        })
        .max_by_key(|observation| observation.observed_at_unix_ms)
        .map(|observation| observation.domain.as_str())
}

// Link DNS across IPv4/IPv6 only when this batch identifies both addresses
// unambiguously by the same MAC. An answer shared by other clients is insufficient.
pub(crate) fn same_batch_device(
    batch: &TelemetryBatch,
    left: &[u8],
    right: &[u8],
    at_ms: u64,
) -> bool {
    let owners = |ip: &[u8]| {
        let mut macs = batch
            .device_observations
            .iter()
            .filter(|item| item.ip == ip && item.last_seen_unix_ms.abs_diff(at_ms) <= 300_000)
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
            .filter(|mac| mac.len() == 6 && mac[0] & 1 == 0 && mac.iter().any(|byte| *byte != 0))
            .collect::<Vec<_>>();
        macs.sort_unstable();
        macs.dedup();
        (macs.len() == 1).then(|| macs[0])
    };
    owners(left).is_some_and(|mac| owners(right) == Some(mac))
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
