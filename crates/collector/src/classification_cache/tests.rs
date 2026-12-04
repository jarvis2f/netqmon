use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;

use netqmon_classifier_client::{
    ClassificationBatchResult, ClassificationResult as WireResult, ClassifiedEntity,
    ClassifierVersion, ClientRequest, ServerResponse,
};
use netqmon_protocol::v1::TelemetryBatch;

use super::*;
use crate::dpi::{SampleAnalysis, SignatureApplicationMatch, engine::DpiResult};
use crate::{
    DisabledGeoProvider, DnsDomainCache, FaviconEndpointCache, FlowAttribution,
    ServiceBindingCache, classify_resolved_batch,
};

use crate::{CollectorState, SqliteStorage};

struct MockClassifier {
    handle: Option<ClassifierHandle>,
    generation: Arc<AtomicU64>,
    version_calls: Arc<AtomicU64>,
    version_has_context: Arc<AtomicBool>,
    server: Option<JoinHandle<()>>,
    _socket_dir: tempfile::TempDir,
}

impl MockClassifier {
    fn new() -> Self {
        let socket_dir = tempfile::tempdir().unwrap();
        let socket_path = socket_dir.path().join("cache.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let generation = Arc::new(AtomicU64::new(7));
        let version_calls = Arc::new(AtomicU64::new(0));
        let version_has_context = Arc::new(AtomicBool::new(true));
        let daemon_generation = Arc::clone(&generation);
        let daemon_version_calls = Arc::clone(&version_calls);
        let daemon_version_has_context = Arc::clone(&version_has_context);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader = BufReader::new(stream.try_clone().unwrap());
            for line in reader.lines() {
                let generation = daemon_generation.load(Ordering::SeqCst);
                let context = || RuleContext {
                    instance_id: "cache-test-instance".to_owned(),
                    rule_generation: generation,
                    entitlement_epoch: 1,
                    rule_version: "test".to_owned(),
                    rule_revision: format!("revision-{generation}"),
                    edition: "community".to_owned(),
                };
                let response = match serde_json::from_str::<ClientRequest>(&line.unwrap()).unwrap()
                {
                    ClientRequest::Handshake {
                        request_id,
                        handshake,
                    } => ServerResponse::Handshake {
                        request_id,
                        handshake,
                        accepted: true,
                        error: None,
                    },
                    ClientRequest::Version { request_id } => {
                        daemon_version_calls.fetch_add(1, Ordering::SeqCst);
                        ServerResponse::Version {
                            request_id,
                            version: ClassifierVersion {
                                version: "test".to_owned(),
                                build: None,
                            },
                            rule_context: daemon_version_has_context
                                .load(Ordering::SeqCst)
                                .then(context),
                        }
                    }
                    ClientRequest::ClassifyBatch {
                        request_id,
                        request,
                    } => ServerResponse::ClassificationBatch {
                        request_id,
                        result: ClassificationBatchResult {
                            rule_context: Some(context()),
                            entries: request
                                .entries
                                .into_iter()
                                .map(|entry| WireResult {
                                    entry_id: entry.entry_id,
                                    application: (!entry
                                        .domain
                                        .is_some_and(|domain| domain.starts_with("cdn.")))
                                    .then(|| ClassifiedEntity {
                                        id: format!("app-{generation}"),
                                        confidence: 1.0,
                                    }),
                                    organization: None,
                                    traffic_class: None,
                                    traffic_role: None,
                                    protocol: None,
                                    evidence: Vec::new(),
                                    device_evidence: Vec::new(),
                                    error: None,
                                })
                                .collect(),
                        },
                    },
                    other => panic!("unexpected request: {other:?}"),
                };
                writeln!(stream, "{}", serde_json::to_string(&response).unwrap()).unwrap();
            }
        });
        Self {
            handle: Some(ClassifierHandle::connect(socket_path).unwrap()),
            generation,
            version_calls,
            version_has_context,
            server: Some(server),
            _socket_dir: socket_dir,
        }
    }

    fn handle(&self) -> &ClassifierHandle {
        self.handle.as_ref().unwrap()
    }

    fn calls(&self) -> (usize, u64) {
        (
            self.handle().classify_batch_call_count(),
            self.version_calls.load(Ordering::SeqCst),
        )
    }
}

impl Drop for MockClassifier {
    fn drop(&mut self) {
        drop(self.handle.take());
        if !std::thread::panicking() {
            self.server.take().unwrap().join().unwrap();
        }
    }
}

fn batch(client_port: u32) -> TelemetryBatch {
    TelemetryBatch {
        gateway_id: "cache-gateway".to_owned(),
        boot_id: "cache-boot".to_owned(),
        sent_at: 2_000,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 6,
            client_ip: vec![192, 0, 2, 1],
            client_port,
            remote_ip: vec![198, 51, 100, 2],
            remote_port: 443,
            first_seen_unix_ms: 1_000,
            last_seen_unix_ms: 2_000,
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn classify(
    mock: &MockClassifier,
    cache: &mut ClassificationCache,
    batch: &TelemetryBatch,
    dns: Option<&str>,
    sample: Option<SampleAnalysis>,
) -> Vec<FlowAttribution> {
    let count = batch.flows.len();
    classify_resolved_batch(
        mock.handle(),
        &DisabledGeoProvider,
        &mut ServiceBindingCache::default(),
        &DnsDomainCache::default(),
        &mut FaviconEndpointCache::default(),
        batch,
        &vec![sample; count],
        false,
        &vec![dns.map(str::to_owned); count],
        &vec![None; count],
        Some(cache),
    )
    .unwrap()
}

fn evidence(hostname: &str, protocol: &str, signature: &str) -> SampleAnalysis {
    SampleAnalysis {
        dpi: Some(DpiResult {
            protocol: protocol.to_owned(),
            source: "ndpi".to_owned(),
            confidence: 1.0,
            metadata: [("hostname".to_owned(), hostname.to_owned())].into(),
        }),
        signatures: vec![SignatureApplicationMatch {
            application_id: signature.to_owned(),
            confidence: 0.9,
            signature_hits: 1,
        }],
    }
}

#[test]
fn classification_cache_hits_on_unchanged_evidence() {
    let mock = MockClassifier::new();
    let mut cache = ClassificationCache::default();
    cache.test_now = Some(Instant::now());
    let mut batch = batch(50001);
    let sample = Some(evidence("host.example", "tls", "signature-a"));
    let first = classify(
        &mock,
        &mut cache,
        &batch,
        Some("cdn.example"),
        sample.clone(),
    );
    assert_eq!(first[0].domain.as_deref(), Some("host.example"));
    assert_eq!(first[0].application_id, "app-7");
    assert_eq!(mock.calls(), (2, 0));

    batch.sent_at += 500;
    batch.flows[0].last_seen_unix_ms += 500;
    let second = classify(
        &mock,
        &mut cache,
        &batch,
        Some("cdn.example"),
        sample.clone(),
    );
    assert_eq!(second[0].domain, first[0].domain);
    assert_eq!(second[0].application_id, first[0].application_id);
    assert_eq!(mock.calls(), (2, 0));

    batch.flows[0].policy_flow_id = "policy-flow".to_owned();
    classify(&mock, &mut cache, &batch, Some("cdn.example"), sample);
    assert_eq!(mock.calls(), (4, 0));
    assert_eq!((cache.stats().hits, cache.stats().misses), (1, 1));
}

#[test]
fn classification_cache_misses_on_evidence_change() {
    let mock = MockClassifier::new();
    let mut cache = ClassificationCache::default();
    cache.test_now = Some(Instant::now());
    let mut batch = batch(50001);
    let changes = [
        (
            "cdn.one.example",
            "host.one.example",
            "tls",
            "signature-a",
            6,
            1,
        ),
        (
            "cdn.two.example",
            "host.one.example",
            "tls",
            "signature-a",
            6,
            1,
        ),
        (
            "cdn.two.example",
            "host.two.example",
            "tls",
            "signature-a",
            6,
            1,
        ),
        (
            "cdn.two.example",
            "host.two.example",
            "tls",
            "signature-b",
            6,
            1,
        ),
        (
            "cdn.two.example",
            "host.two.example",
            "quic",
            "signature-b",
            6,
            1,
        ),
        (
            "cdn.two.example",
            "host.two.example",
            "quic",
            "signature-b",
            17,
            1,
        ),
        (
            "cdn.two.example",
            "host.two.example",
            "quic",
            "signature-b",
            17,
            2,
        ),
    ];
    for (index, (dns, hostname, dpi_protocol, signature, protocol, hits)) in
        changes.into_iter().enumerate()
    {
        batch.flows[0].protocol = protocol;
        let mut sample = evidence(hostname, dpi_protocol, signature);
        sample.signatures[0].signature_hits = hits;
        let attribution = classify(&mock, &mut cache, &batch, Some(dns), Some(sample));
        assert_eq!(attribution[0].domain.as_deref(), Some(hostname));
        assert_eq!(mock.calls(), (2 * (index + 1), 0));
    }
    assert_eq!((cache.stats().hits, cache.stats().misses), (0, 7));
}

#[test]
fn classification_cache_misses_on_generation_change() {
    let mock = MockClassifier::new();
    let mut cache = ClassificationCache::default();
    let now = Instant::now();
    cache.test_now = Some(now);
    let mut telemetry = batch(50001);
    assert_eq!(
        classify(&mock, &mut cache, &telemetry, None, None)[0].application_id,
        "app-7"
    );
    mock.generation.store(8, Ordering::SeqCst);
    cache.test_now = Some(now + GENERATION_PROBE_INTERVAL);
    assert_eq!(
        classify(&mock, &mut cache, &telemetry, None, None)[0].application_id,
        "app-8"
    );
    assert_eq!(mock.calls(), (2, 1));
    assert_eq!(cache.stats().generation_invalidations, 1);
    assert_eq!((cache.stats().hits, cache.stats().misses), (0, 2));
    assert_eq!(mock.handle().rule_context().unwrap().rule_generation, 8);

    // A fresh miss can reveal a reload before the next timed probe.
    mock.generation.store(9, Ordering::SeqCst);
    telemetry.flows.extend(batch(50002).flows);
    assert!(
        classify(&mock, &mut cache, &telemetry, None, None)
            .iter()
            .all(|attribution| attribution.application_id == "app-9")
    );
    assert_eq!(mock.calls(), (4, 1));
    assert_eq!(cache.stats().generation_invalidations, 2);
    assert_eq!((cache.stats().hits, cache.stats().misses), (0, 4));
}

#[test]
fn classification_cache_evicts_at_capacity() {
    let mock = MockClassifier::new();
    let mut cache = ClassificationCache::new(2);
    cache.test_now = Some(Instant::now());
    for port in [50001, 50002, 50001, 50003] {
        classify(&mock, &mut cache, &batch(port), None, None);
    }
    assert_eq!(cache.entries.len(), 2);
    assert_eq!(cache.lru.len(), 2);
    assert_eq!(cache.stats().evictions, 1);
    classify(&mock, &mut cache, &batch(50001), None, None);
    assert_eq!(mock.calls(), (3, 0));
    classify(&mock, &mut cache, &batch(50002), None, None);
    assert_eq!(mock.calls(), (4, 0));
}

#[test]
fn classification_cache_stats_are_observable() {
    let mock = MockClassifier::new();
    let state = CollectorState::with_storage(
        "enroll",
        SqliteStorage::open_control_plane_in_memory().unwrap(),
        mock.handle().clone(),
    )
    .unwrap();
    let mut batch = batch(50001);
    state
        .lock()
        .storage
        .save_gateway(&batch.gateway_id, "fixture", "1", &[0; 32], 0)
        .unwrap();
    let now = Instant::now();
    state.lock().classification_cache.test_now = Some(now);
    assert_eq!(
        state.lock().classification_cache.stats(),
        CacheStats::default()
    );
    for sequence in 1..=2 {
        batch.sequence = sequence;
        state.accept_batch(&batch).unwrap();
    }
    assert_eq!(
        state.lock().classification_cache.stats(),
        CacheStats {
            hits: 1,
            misses: 1,
            ..CacheStats::default()
        }
    );
    assert_eq!(mock.calls(), (1, 0));

    state.lock().classification_cache.test_now = Some(now + CLASSIFICATION_CACHE_TTL);
    batch.sequence = 3;
    state.accept_batch(&batch).unwrap();
    assert_eq!(
        state.lock().classification_cache.stats(),
        CacheStats {
            hits: 1,
            misses: 2,
            ..CacheStats::default()
        }
    );
    assert_eq!(mock.calls(), (2, 0));
}

#[test]
fn classification_cache_probes_generation_at_interval() {
    let mock = MockClassifier::new();
    let mut cache = ClassificationCache::default();
    let now = Instant::now();
    cache.test_now = Some(now);
    let batch = batch(50001);
    classify(&mock, &mut cache, &batch, None, None);
    for millis in [1_000, 1_100, 1_999] {
        cache.test_now = Some(now + Duration::from_millis(millis));
        classify(&mock, &mut cache, &batch, None, None);
        assert_eq!(mock.calls(), (1, 1));
    }
    cache.test_now = Some(now + Duration::from_millis(2_000));
    classify(&mock, &mut cache, &batch, None, None);
    assert_eq!(mock.calls(), (1, 2));
    assert_eq!((cache.stats().hits, cache.stats().misses), (4, 1));

    // A Version response without context cannot validate a cached result.
    mock.version_has_context.store(false, Ordering::SeqCst);
    cache.test_now = Some(now + Duration::from_secs(3));
    classify(&mock, &mut cache, &batch, None, None);
    assert_eq!(mock.calls(), (2, 3));
    assert_eq!((cache.stats().hits, cache.stats().misses), (4, 2));
}

#[test]
#[ignore = "manual p2a-4 measurement"]
fn p2a4_measure_classification_cache() {
    use std::mem::size_of;
    eprintln!(
        "CC_SIZES key={}B versioned_key={}B entry={}B result={}B cache={}B",
        size_of::<ClassificationKey>(),
        size_of::<VersionedKey>(),
        size_of::<Entry>(),
        size_of::<ClassificationResult>(),
        size_of::<ClassificationCache>()
    );

    fn estimate_cache_bytes(cache: &ClassificationCache) -> usize {
        // HashMap bucket table: capacity * (size_of::<(Arc<VersionedKey>, Entry)>() + 1 control byte)
        // + Arc<VersionedKey> heap (16B counters + VersionedKey)
        // + BTreeMap<u64, Arc<VersionedKey>> (~48B/node average overhead)
        // + string/vec heap inside ClassificationResult
        let map_table =
            cache.entries.capacity() * (size_of::<Arc<VersionedKey>>() + size_of::<Entry>() + 8);
        let arc_nodes = cache.entries.len() * (16 + size_of::<VersionedKey>());
        let lru_nodes = cache.lru.len() * (size_of::<u64>() + size_of::<Arc<VersionedKey>>() + 24);
        let result_heap: usize = cache
            .entries
            .values()
            .map(|entry| {
                let app_heap = entry
                    .result
                    .application
                    .as_ref()
                    .map_or(0, |a| a.id.capacity());
                let org_heap = entry
                    .result
                    .organization
                    .as_ref()
                    .map_or(0, |o| o.id.capacity());
                let tc_heap = entry
                    .result
                    .traffic_class
                    .as_ref()
                    .map_or(0, |t| t.id.capacity());
                let tr_heap = entry
                    .result
                    .traffic_role
                    .as_ref()
                    .map_or(0, |t| t.capacity());
                let proto_heap = entry
                    .result
                    .protocol
                    .as_ref()
                    .map_or(0, |p| p.id.capacity());
                let ev_heap = entry.result.evidence.capacity()
                    * size_of::<netqmon_classifier_client::ClassificationEvidence>();
                app_heap + org_heap + tc_heap + tr_heap + proto_heap + ev_heap
            })
            .sum();
        map_table + arc_nodes + lru_nodes + result_heap
    }

    for cap in [1024usize, 2048, 4096, 8192] {
        for working_set in [1000usize, 3000, 6000] {
            let mock = MockClassifier::new();
            let mut cache = ClassificationCache::new(cap);
            let now = Instant::now();
            cache.test_now = Some(now);
            let sample = Some(evidence("host.example", "tls", "signature-a"));

            let t0 = Instant::now();
            // 5 rounds of `working_set` flows (chunked in 500-flow batches like live ingest)
            for round in 0..5 {
                for start in (0..working_set).step_by(500) {
                    let end = (start + 500).min(working_set);
                    let mut b = TelemetryBatch {
                        gateway_id: "cache-gateway".to_owned(),
                        boot_id: "cache-boot".to_owned(),
                        sent_at: 2_000 + round * 1_000,
                        flows: (start..end)
                            .map(|i| FlowDelta {
                                ip_version: 4,
                                protocol: 6,
                                client_ip: vec![192, 0, 2, (i / 250 + 1) as u8],
                                client_port: 10_000 + i as u32,
                                remote_ip: vec![198, 51, 100, 2],
                                remote_port: 443,
                                first_seen_unix_ms: 1_000,
                                last_seen_unix_ms: 2_000 + round * 1_000,
                                ..Default::default()
                            })
                            .collect(),
                        ..Default::default()
                    };
                    let count = b.flows.len();
                    let _ = classify_resolved_batch(
                        mock.handle(),
                        &DisabledGeoProvider,
                        &mut ServiceBindingCache::default(),
                        &DnsDomainCache::default(),
                        &mut FaviconEndpointCache::default(),
                        &b,
                        &vec![sample.clone(); count],
                        false,
                        &vec![Some("cdn.example".to_owned()); count],
                        &vec![None; count],
                        Some(&mut cache),
                    )
                    .unwrap();
                    b.flows.clear();
                }
            }
            let elapsed = t0.elapsed();
            let st = cache.stats();
            let total = st.hits + st.misses;
            let hit_rate = if total > 0 {
                (st.hits as f64 / total as f64) * 100.0
            } else {
                0.0
            };
            let est_bytes = estimate_cache_bytes(&cache);
            let (ipc_batches, _) = mock.calls();
            eprintln!(
                "CC_BENCH cap={cap} ws={working_set} entries={} est_bytes={} hits={} misses={} evictions={} hit_rate={hit_rate:.2}% ipc_batches={ipc_batches} elapsed_ms={:.2}",
                cache.entries.len(),
                est_bytes,
                st.hits,
                st.misses,
                st.evictions,
                elapsed.as_secs_f64() * 1000.0
            );
        }
    }
}
