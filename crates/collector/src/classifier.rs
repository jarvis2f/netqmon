use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, Instant},
};

use base64::Engine as _;

use netqmon_classifier_client::{
    ApplicationSignatureEvidence, ClassificationBatchRequest, ClassificationError,
    ClassificationRequest, ClassifierClient, ClassifierClientConfig, ClassifierEntitlement,
    DeviceEvidenceInput, DeviceEvidenceResult, DpiEvidence as WireDpiEvidence, EntitlementLease,
    EntityKind, EntityMetadata as WireMetadata,
    FlowSampleApplicationMatch as WireFlowSampleApplicationMatch, FlowSampleMatchBatchRequest,
    FlowSampleMatchRequest, FlowSampleMatchResult, RuleContext, SamplePacketDirection,
    SamplePacketInput as WireSamplePacketInput,
};

use crate::dpi::{SignatureApplicationMatch, SignatureMatcher};
use netqmon_protocol::v1::{FlowSampleKey, SamplePacket};

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct EntityClassification {
    pub id: String,
    pub confidence: f64,
}
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct TrafficClassClassification {
    pub id: String,
    pub confidence: f64,
}
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ProtocolClassification {
    pub id: String,
    pub confidence: f64,
}
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ClassificationEvidence {
    pub evidence_type: String,
    pub value: String,
    pub source: String,
    pub weight: f64,
}
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct ClassificationResult {
    pub organization: Option<EntityClassification>,
    pub application: Option<EntityClassification>,
    pub traffic_class: Option<TrafficClassClassification>,
    pub traffic_role: Option<String>,
    pub protocol: Option<ProtocolClassification>,
    pub evidence: Vec<ClassificationEvidence>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct IconMetadata {
    pub domain: Option<String>,
    pub fallback_domains: Vec<String>,
    pub local_fallback: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct EntityMetadata {
    pub id: String,
    pub name: String,
    pub icon: IconMetadata,
    pub organization_id: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct RuleDiagnostics {
    pub classifier_version: Option<String>,
    pub stats: Option<netqmon_classifier_client::RuleStats>,
    pub availability: String,
    pub last_error: Option<String>,
}
#[derive(Clone, Debug)]
pub struct ClassificationInput<'a> {
    pub domain: Option<&'a str>,
    pub remote_ip: IpAddr,
    pub remote_asn: Option<u32>,
    pub remote_port: u16,
    pub protocol: u8,
    pub dpi: Option<DpiEvidence<'a>>,
    pub signatures: Vec<SignatureApplicationMatch>,
}
#[derive(Clone, Copy, Debug)]
pub struct DpiEvidence<'a> {
    pub application_protocol: Option<&'a str>,
    pub protocol: &'a str,
    pub source: &'a str,
    pub confidence: f64,
}

impl ClassificationInput<'_> {
    pub(crate) fn to_request(&self, entry_id: String, domain_only: bool) -> ClassificationRequest {
        ClassificationRequest {
            entry_id,
            domain_only,
            domain: self.domain.map(str::to_owned),
            remote_ip: Some(self.remote_ip.to_string()),
            remote_asn: self.remote_asn,
            remote_port: Some(self.remote_port),
            protocol: Some(self.protocol.to_string()),
            favicon_sha256: None,
            signature_evidence: signature_evidence(&self.signatures),
            dpi_evidence: self.dpi.map(|dpi| WireDpiEvidence {
                source: dpi.source.to_owned(),
                signals: vec![format!("protocol={}", dpi.protocol)],
                attributes: [
                    ("protocol".to_owned(), dpi.protocol.to_owned()),
                    ("confidence".to_owned(), dpi.confidence.to_string()),
                ]
                .into_iter()
                .chain(
                    dpi.application_protocol
                        .map(|value| ("application_protocol".to_owned(), value.to_owned())),
                )
                .collect(),
            }),
            device_evidence: Vec::new(),
        }
    }
}

pub(crate) struct DeviceFingerprintInput {
    pub entry_id: String,
    pub evidence: Vec<DeviceEvidenceInput>,
}

const METADATA_CACHE_CAPACITY: usize = 8192;
const METADATA_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Default)]
struct MetadataCache {
    entries: HashMap<(u8, String), (Option<EntityMetadata>, Instant)>,
    epoch: u64,
}

impl MetadataCache {
    fn kind_tag(kind: EntityKind) -> u8 {
        match kind {
            EntityKind::Application => 0,
            EntityKind::Organization => 1,
        }
    }

    fn get(&self, kind: EntityKind, id: &str) -> (Option<Option<EntityMetadata>>, u64) {
        let key = (Self::kind_tag(kind), id.to_owned());
        let hit = self.entries.get(&key).and_then(|(value, inserted_at)| {
            (inserted_at.elapsed() < METADATA_CACHE_TTL).then(|| value.clone())
        });
        (hit, self.epoch)
    }

    fn insert_if_epoch(
        &mut self,
        expected_epoch: u64,
        kind: EntityKind,
        id: &str,
        value: Option<EntityMetadata>,
    ) {
        if self.epoch != expected_epoch {
            return;
        }
        if self.entries.len() >= METADATA_CACHE_CAPACITY {
            let now = Instant::now();
            self.entries.retain(|_, (_, inserted_at)| {
                now.saturating_duration_since(*inserted_at) < METADATA_CACHE_TTL
            });
            if self.entries.len() >= METADATA_CACHE_CAPACITY {
                self.entries.clear();
            }
        }
        self.entries.insert(
            (Self::kind_tag(kind), id.to_owned()),
            (value, Instant::now()),
        );
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.epoch = self.epoch.wrapping_add(1);
    }
}

#[derive(Clone)]
pub struct ClassifierHandle {
    client: Arc<ClassifierClient>,
    availability: Arc<Mutex<AvailabilityState>>,
    demo_metadata: bool,
    rule_context: Arc<Mutex<Option<RuleContext>>>,
    metadata_cache: Arc<RwLock<MetadataCache>>,
    #[cfg(test)]
    test_mode: bool,
    #[cfg(test)]
    test_entitlement: Arc<Mutex<Option<ClassifierEntitlement>>>,
    #[cfg(test)]
    test_classify_batch_calls: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    test_match_samples_batch_calls: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Availability {
    Unavailable,
    Connecting,
    Ready,
}

impl Availability {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Connecting => "connecting",
            Self::Ready => "ready",
        }
    }
}

#[derive(Debug)]
struct AvailabilityState {
    state: Availability,
    next_probe: Instant,
    failure_delay: Duration,
    last_error: Option<String>,
}

impl Default for AvailabilityState {
    fn default() -> Self {
        Self {
            state: Availability::Unavailable,
            next_probe: Instant::now(),
            failure_delay: Duration::from_secs(1),
            last_error: None,
        }
    }
}

const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);
const CIRCUIT_OPEN_ERROR: &str = "classifier unavailable (reconnect scheduled)";
/// `classifierd` enforces `MAX_BATCH_ENTRIES = 1024` per `ClassifyBatch` IPC call.
const MAX_CLASSIFY_BATCH_ENTRIES: usize = 1024;
/// `classifierd` enforces at most 128 entries and 2 MiB raw packet payload bytes
/// per `MatchFlowSamplesBatch` IPC call.
const MAX_SAMPLE_MATCH_BATCH_ENTRIES: usize = 128;
const MAX_SAMPLE_MATCH_BATCH_BYTES: usize = 2 * 1024 * 1024;

fn map_classification_result(
    result: netqmon_classifier_client::ClassificationResult,
) -> ClassificationResult {
    ClassificationResult {
        organization: result.organization.map(|v| EntityClassification {
            id: v.id,
            confidence: v.confidence,
        }),
        application: result.application.map(|v| EntityClassification {
            id: v.id,
            confidence: v.confidence,
        }),
        traffic_class: result.traffic_class.map(|v| TrafficClassClassification {
            id: v.id,
            confidence: v.confidence,
        }),
        traffic_role: result.traffic_role,
        protocol: result.protocol.map(|v| ProtocolClassification {
            id: v.id,
            confidence: v.confidence,
        }),
        evidence: result
            .evidence
            .into_iter()
            .map(|v| ClassificationEvidence {
                evidence_type: v.evidence_type,
                value: v.value,
                source: v.source,
                weight: v.weight,
            })
            .collect(),
    }
}

const CLASSIFIER_CONNECT_TIMEOUT_MS: u64 = 250;
const CLASSIFIER_READ_TIMEOUT_MS: u64 = 500;
const CLASSIFIER_WRITE_TIMEOUT_MS: u64 = 500;

impl ClassifierHandle {
    pub fn connect(socket_path: PathBuf) -> Result<Self, String> {
        let client = ClassifierClient::new(ClassifierClientConfig {
            socket_path,
            connect_timeout: Duration::from_millis(CLASSIFIER_CONNECT_TIMEOUT_MS),
            read_timeout: Duration::from_millis(CLASSIFIER_READ_TIMEOUT_MS),
            write_timeout: Duration::from_millis(CLASSIFIER_WRITE_TIMEOUT_MS),
            ..ClassifierClientConfig::default()
        })
        .map_err(|error| error.to_string())?;
        Ok(Self {
            client: Arc::new(client),
            availability: Arc::new(Mutex::new(AvailabilityState::default())),
            demo_metadata: false,
            rule_context: Arc::new(Mutex::new(None)),
            metadata_cache: Arc::new(RwLock::new(MetadataCache::default())),
            #[cfg(test)]
            test_mode: false,
            #[cfg(test)]
            test_entitlement: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            test_classify_batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            test_match_samples_batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    pub(crate) fn for_demo() -> Self {
        let mut handle = Self::connect(PathBuf::from("/disabled/classifierd.sock"))
            .expect("demo classifier config");
        handle
            .availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state = Availability::Ready;
        handle.demo_metadata = true;
        handle
    }

    #[cfg(test)]
    pub fn test_default() -> Self {
        Self {
            client: Arc::new(
                ClassifierClient::new(ClassifierClientConfig {
                    socket_path: PathBuf::from("/missing/classifierd.sock"),
                    connect_timeout: std::time::Duration::from_millis(1),
                    ..Default::default()
                })
                .expect("test client config"),
            ),
            availability: Arc::new(Mutex::new(AvailabilityState {
                state: Availability::Ready,
                ..AvailabilityState::default()
            })),
            demo_metadata: false,
            rule_context: Arc::new(Mutex::new(None)),
            metadata_cache: Arc::new(RwLock::new(MetadataCache::default())),
            test_mode: true,
            test_entitlement: Arc::new(Mutex::new(None)),
            test_classify_batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            test_match_samples_batch_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub fn classify_many(
        &self,
        inputs: &[ClassificationInput<'_>],
    ) -> Vec<Result<ClassificationResult, String>> {
        self.classify_many_with_context(inputs).0
    }

    pub(crate) fn classify_many_with_context(
        &self,
        inputs: &[ClassificationInput<'_>],
    ) -> (
        Vec<Result<ClassificationResult, String>>,
        Option<RuleContext>,
    ) {
        if inputs.is_empty() {
            return (Vec::new(), None);
        }
        #[cfg(test)]
        if self.test_mode {
            let results = inputs
                .iter()
                .map(|input| Ok(fixture_classification(input)))
                .collect();
            return (results, None);
        }
        let requests = inputs
            .iter()
            .enumerate()
            .map(|(index, input)| input.to_request(index.to_string(), false))
            .collect::<Vec<_>>();
        self.classify_requests_with_context(requests)
    }

    pub(crate) fn classify_requests_with_context(
        &self,
        requests: Vec<ClassificationRequest>,
    ) -> (
        Vec<Result<ClassificationResult, String>>,
        Option<RuleContext>,
    ) {
        if requests.is_empty() {
            return (Vec::new(), None);
        }
        #[cfg(test)]
        if self.test_mode {
            let results = requests
                .iter()
                .map(|request| Ok(fixture_classification_for_request(request)))
                .collect();
            return (results, None);
        }
        let mut results = Vec::with_capacity(requests.len());
        let mut context = None;
        // classifierd enforces MAX_BATCH_ENTRIES = 1024 per ClassifyBatch frame.
        for (index, chunk) in requests.chunks(MAX_CLASSIFY_BATCH_ENTRIES).enumerate() {
            let response = match self.request(|client| {
                #[cfg(test)]
                self.test_classify_batch_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                client.classify_batch(ClassificationBatchRequest {
                    entries: chunk.to_vec(),
                    expected_rule_context: None,
                })
            }) {
                Ok(response) => response,
                Err(error) => {
                    let remaining = requests.len() - results.len();
                    results.extend((0..remaining).map(|_| Err(error.clone())));
                    return (results, None);
                }
            };
            self.observe_rule_context(response.rule_context.clone());
            if index == 0 {
                context.clone_from(&response.rule_context);
            } else if context != response.rule_context {
                context = None;
            }
            let mut by_id = response
                .entries
                .into_iter()
                .map(|entry| (entry.entry_id.clone(), entry))
                .collect::<HashMap<_, _>>();
            for request in chunk {
                let id = &request.entry_id;
                let Some(result) = by_id.remove(id) else {
                    results.push(Err(format!("classifier returned no result for entry {id}")));
                    continue;
                };
                if let Some(error) = result.error {
                    results.push(Err(format!("{}: {}", error.code, error.message)));
                } else {
                    results.push(Ok(map_classification_result(result)));
                }
            }
        }
        (results, context)
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .state
            == Availability::Ready
    }

    pub fn rule_context(&self) -> Option<RuleContext> {
        self.rule_context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn clear_metadata_cache(&self) {
        self.metadata_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    fn observe_rule_context(&self, ctx: Option<RuleContext>) {
        if let Some(ctx) = ctx {
            let mut slot = self
                .rule_context
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if slot.as_ref() != Some(&ctx) {
                *slot = Some(ctx);
                drop(slot);
                self.clear_metadata_cache();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn classify_batch_call_count(&self) -> usize {
        self.test_classify_batch_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn match_samples_batch_call_count(&self) -> usize {
        self.test_match_samples_batch_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn health(&self) -> Result<(), String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok(());
        }
        self.request(|client| client.health().map(|_| ()))
    }

    pub fn classifier_version(&self) -> Result<String, String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok("test".to_owned());
        }
        self.request(|client| client.classifier_version().map(|value| value.version))
    }

    pub(crate) fn probe_rule_context(&self) -> Result<Option<RuleContext>, String> {
        let (_, context) = self.request(ClassifierClient::classifier_version_with_rule_context)?;
        self.observe_rule_context(context.clone());
        Ok(context)
    }

    pub fn rule_version(&self) -> Result<String, String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok("test".to_owned());
        }
        self.request(|client| client.rule_version().map(|value| value.version))
    }

    pub fn rule_stats(&self) -> Result<netqmon_classifier_client::RuleStats, String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok(fixture_rule_stats());
        }
        self.request(ClassifierClient::rule_stats)
    }

    pub fn reload_rules(&self) -> Result<netqmon_classifier_client::RuleStats, String> {
        #[cfg(test)]
        if self.test_mode {
            self.clear_metadata_cache();
            return Ok(fixture_rule_stats());
        }
        let stats = self.request(ClassifierClient::reload_rules)?;
        self.clear_metadata_cache();
        Ok(stats)
    }

    pub fn identity(&self) -> Result<netqmon_classifier_client::ClassifierIdentity, String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok(netqmon_classifier_client::ClassifierIdentity {
                key_id: "test-key-id".to_owned(),
                public_key: "00".repeat(32),
            });
        }
        self.request(ClassifierClient::identity)
    }

    pub(crate) fn quality_client(
        &self,
    ) -> Result<ClassifierClient, netqmon_classifier_client::ClassifierClientError> {
        ClassifierClient::new(self.client.config().clone())
    }

    pub fn apply_entitlement(
        &self,
        entitlement: EntitlementLease,
    ) -> Result<ClassifierEntitlement, String> {
        #[cfg(test)]
        if self.test_mode {
            let res = ClassifierEntitlement {
                edition: entitlement.edition,
                license_status: entitlement.license_status,
                lease_valid_until: Some(entitlement.lease_valid_until),
                rule_version: Some("test".into()),
            };
            *self
                .test_entitlement
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(res.clone());
            self.clear_metadata_cache();
            return Ok(res);
        }
        let result = self.request(|client| client.apply_entitlement(entitlement))?;
        self.clear_metadata_cache();
        Ok(result)
    }

    pub fn entitlement_status(&self) -> Result<ClassifierEntitlement, String> {
        #[cfg(test)]
        if self.test_mode {
            if let Some(stored) = self
                .test_entitlement
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                return Ok(stored);
            }
            return Ok(ClassifierEntitlement {
                edition: "community".into(),
                license_status: "unlicensed".into(),
                lease_valid_until: None,
                rule_version: Some("test".into()),
            });
        }
        self.request(ClassifierClient::entitlement_status)
    }

    fn classify_request(
        &self,
        request: ClassificationRequest,
    ) -> Result<ClassificationResult, String> {
        let response = self.request(|client| {
            client.classify_batch(ClassificationBatchRequest {
                entries: vec![request],
                expected_rule_context: None,
            })
        })?;
        let result = response
            .entries
            .into_iter()
            .next()
            .ok_or_else(|| "classifier returned an empty result".to_owned())?;
        if let Some(error) = result.error {
            return Err(format!("{}: {}", error.code, error.message));
        }
        Ok(map_classification_result(result))
    }

    pub fn classify_favicon_sha256(&self, digest: &[u8]) -> Result<ClassificationResult, String> {
        #[cfg(test)]
        if self.test_mode {
            let _ = digest;
            return Ok(ClassificationResult {
                organization: Some(EntityClassification {
                    id: "selfhost".to_owned(),
                    confidence: 1.0,
                }),
                application: Some(EntityClassification {
                    id: "selfhost_jellyfin".to_owned(),
                    confidence: 1.0,
                }),
                traffic_class: Some(TrafficClassClassification {
                    id: "streaming".to_owned(),
                    confidence: 1.0,
                }),
                traffic_role: None,
                protocol: None,
                evidence: Vec::new(),
            });
        }
        let request = ClassificationRequest {
            entry_id: "favicon".to_owned(),
            domain_only: false,
            domain: None,
            remote_ip: None,
            remote_asn: None,
            remote_port: None,
            protocol: None,
            favicon_sha256: Some(hex_digest(digest)),
            dpi_evidence: None,
            device_evidence: Vec::new(),
            signature_evidence: Vec::new(),
        };
        self.classify_request(request)
    }

    pub fn classify_devices(
        &self,
        inputs: Vec<DeviceFingerprintInput>,
    ) -> Result<HashMap<String, Vec<DeviceEvidenceResult>>, String> {
        #[cfg(test)]
        if self.test_mode {
            let mut results = HashMap::new();
            for input in inputs {
                let mut evidence = Vec::new();
                for ev in &input.evidence {
                    let text = ev.text.as_deref().unwrap_or_default();
                    if (ev.field == "service" && text.contains("_ipp"))
                        || (ev.field == "hostname" && text.contains("printer"))
                        || (ev.field == "mdns_model" && text.contains("LaserJet"))
                        || text.contains("printer")
                        || text.contains("LaserJet")
                    {
                        let mut metadata = std::collections::BTreeMap::new();
                        metadata.insert("device_type".to_owned(), "printer".to_owned());
                        evidence.push(DeviceEvidenceResult {
                            source: "test-fixture".to_owned(),
                            field: "device_type".to_owned(),
                            value: "printer".to_owned(),
                            confidence: 1.0,
                            rule_id: Some("printer-fixture".to_owned()),
                            priority: 100,
                            metadata,
                        });
                    }
                }
                results.insert(input.entry_id, evidence);
            }
            return Ok(results);
        }
        let requests = inputs
            .into_iter()
            .map(|input| ClassificationRequest {
                entry_id: input.entry_id,
                domain_only: false,
                domain: None,
                remote_ip: None,
                remote_asn: None,
                remote_port: None,
                protocol: None,
                favicon_sha256: None,
                dpi_evidence: None,
                device_evidence: input.evidence,
                signature_evidence: Vec::new(),
            })
            .collect::<Vec<_>>();
        let mut results = HashMap::new();
        for chunk in requests.chunks(MAX_CLASSIFY_BATCH_ENTRIES) {
            let response = self.request(|client| {
                client.classify_batch(ClassificationBatchRequest {
                    entries: chunk.to_vec(),
                    expected_rule_context: None,
                })
            })?;
            for result in response.entries {
                if let Some(error) = result.error {
                    return Err(format!("{}: {}", error.code, error.message));
                }
                results.insert(result.entry_id, result.device_evidence);
            }
        }
        Ok(results)
    }

    pub fn application_metadata(&self, id: &str) -> Option<EntityMetadata> {
        self.metadata(EntityKind::Application, id)
    }
    pub fn organization_metadata(&self, id: &str) -> Option<EntityMetadata> {
        self.metadata(EntityKind::Organization, id)
    }
    fn metadata(&self, kind: EntityKind, id: &str) -> Option<EntityMetadata> {
        if self.demo_metadata {
            return crate::demo::metadata(kind, id);
        }
        if id.is_empty() || id == "unknown" {
            return None;
        }
        #[cfg(test)]
        if self.test_mode {
            return fixture_metadata(kind, id);
        }
        let (cached, pre_epoch) = self
            .metadata_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(kind, id);
        if let Some(hit) = cached {
            return hit;
        }
        let Ok(raw) = self.request(|client| client.metadata(kind, id)) else {
            return None;
        };
        let mapped = raw.map(map_metadata);
        self.metadata_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert_if_epoch(pre_epoch, kind, id, mapped.clone());
        mapped
    }
    pub fn match_flow_samples(
        &self,
        request: FlowSampleMatchRequest,
    ) -> Result<Vec<SignatureApplicationMatch>, String> {
        #[cfg(test)]
        if self.test_mode {
            return Ok(fixture_signature_matches(&request));
        }
        let result = self.request(|client| client.match_flow_samples(request))?;
        Ok(result
            .matches
            .into_iter()
            .map(map_signature_match)
            .collect())
    }

    pub fn match_samples_batch(
        &self,
        requests: Vec<FlowSampleMatchRequest>,
    ) -> Vec<Result<FlowSampleMatchResult, ClassificationError>> {
        if requests.is_empty() {
            return Vec::new();
        }
        #[cfg(test)]
        if self.test_mode {
            return requests
                .iter()
                .map(|request| {
                    Ok(FlowSampleMatchResult {
                        matches: fixture_signature_matches(request)
                            .into_iter()
                            .map(|matched| WireFlowSampleApplicationMatch {
                                application_id: matched.application_id,
                                confidence: matched.confidence,
                                signature_hits: matched.signature_hits,
                            })
                            .collect(),
                    })
                })
                .collect();
        }
        let total_requests = requests.len();
        let mut results = Vec::with_capacity(total_requests);
        for chunk in chunk_sample_match_requests(requests) {
            let chunk_len = chunk.len();
            let response = match self.request(|client| {
                #[cfg(test)]
                self.test_match_samples_batch_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                client.match_flow_samples_batch(FlowSampleMatchBatchRequest {
                    entries: chunk,
                    expected_rule_context: None,
                })
            }) {
                Ok(response) => response,
                Err(error) => {
                    let remaining = total_requests - results.len();
                    results.extend((0..remaining).map(|_| {
                        Err(ClassificationError {
                            code: "ipc_error".to_owned(),
                            message: error.clone(),
                        })
                    }));
                    break;
                }
            };
            self.observe_rule_context(response.rule_context.clone());
            let mut entries = response.entries.into_iter();
            for idx in 0..chunk_len {
                let entry = entries.next();
                if let Some(Some(error)) = response.errors.get(idx) {
                    results.push(Err(error.clone()));
                } else if let Some(entry) = entry {
                    results.push(Ok(entry));
                } else {
                    results.push(Err(ClassificationError {
                        code: "invalid_response".to_owned(),
                        message: format!(
                            "classifier returned no sample match result for entry {idx}"
                        ),
                    }));
                }
            }
        }
        results
    }

    pub fn diagnostics(&self) -> RuleDiagnostics {
        let stats = self.rule_stats().ok();
        let classifier_version = self.classifier_version().ok();
        let state = self
            .availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        RuleDiagnostics {
            classifier_version,
            stats,
            availability: state.state.as_str().to_owned(),
            last_error: state.last_error.clone(),
        }
    }

    fn request<T>(
        &self,
        operation: impl FnOnce(
            &ClassifierClient,
        ) -> Result<T, netqmon_classifier_client::ClassifierClientError>,
    ) -> Result<T, String> {
        self.begin_request()?;
        match operation(&self.client) {
            Ok(value) => {
                self.mark_ready();
                Ok(value)
            }
            Err(error) => {
                let error = error.to_string();
                self.mark_unavailable(&error);
                Err(error)
            }
        }
    }

    fn begin_request(&self) -> Result<(), String> {
        let mut state = self
            .availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.state == Availability::Ready {
            return Ok(());
        }
        if state.state == Availability::Unavailable && Instant::now() >= state.next_probe {
            state.state = Availability::Connecting;
            return Ok(());
        }
        Err(CIRCUIT_OPEN_ERROR.to_owned())
    }

    fn mark_ready(&self) {
        let mut state = self
            .availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let recovered = state.state != Availability::Ready;
        state.state = Availability::Ready;
        state.failure_delay = Duration::from_secs(1);
        state.last_error = None;
        if recovered {
            tracing::info!("classifier IPC became ready");
        }
    }

    fn mark_unavailable(&self, error: &str) {
        let mut state = self
            .availability
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let was_available = state.state == Availability::Ready;
        let delay = state.failure_delay;
        state.state = Availability::Unavailable;
        state.next_probe = Instant::now() + delay;
        state.failure_delay = delay.saturating_mul(2).min(MAX_RETRY_DELAY);
        state.last_error = Some(error.to_owned());
        if was_available {
            tracing::warn!(%error, "classifier IPC became unavailable");
        }
    }

    pub fn valid_icon_hostname_for_metadata(hostname: &str) -> bool {
        !hostname.is_empty()
            && hostname.len() <= 253
            && hostname.contains('.')
            && !hostname.chars().any(|ch| matches!(ch, '/' | ':' | '*'))
            && hostname.parse::<IpAddr>().is_err()
            && hostname.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
    }
}

#[cfg(test)]
fn fixture_signature_classification(
    signature: &SignatureApplicationMatch,
    dpi_protocol: Option<&str>,
) -> ClassificationResult {
    let organization = match signature.application_id.as_str() {
        "honor_of_kings" | "qq_speed" => Some("tencent"),
        _ => None,
    };
    ClassificationResult {
        organization: organization.map(|id| EntityClassification {
            id: id.to_owned(),
            confidence: 1.0,
        }),
        application: Some(EntityClassification {
            id: signature.application_id.clone(),
            confidence: signature.confidence,
        }),
        traffic_class: Some(TrafficClassClassification {
            id: "gaming".to_owned(),
            confidence: signature.confidence,
        }),
        traffic_role: None,
        protocol: dpi_protocol.map(|protocol| ProtocolClassification {
            id: protocol.to_ascii_lowercase(),
            confidence: 1.0,
        }),
        evidence: vec![ClassificationEvidence {
            evidence_type: "payload_signature".to_owned(),
            value: signature.application_id.clone(),
            source: "payload_signature".to_owned(),
            weight: signature.confidence,
        }],
    }
}

#[cfg(test)]
fn fixture_rule_stats() -> netqmon_classifier_client::RuleStats {
    netqmon_classifier_client::RuleStats {
        application_count: 3,
        selfhost_application_count: 1,
        client_count: 1,
        protocol_count: 2,
        rule_version: "test-rule-version".to_owned(),
        updated_at_unix_ms: 1_800_000_000_000,
        ..Default::default()
    }
}

#[cfg(test)]
fn fixture_classification_for_request(request: &ClassificationRequest) -> ClassificationResult {
    let unspecified = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
    if request.domain_only {
        return fixture_classification(&ClassificationInput {
            domain: request.domain.as_deref(),
            remote_ip: unspecified,
            remote_asn: None,
            remote_port: 0,
            protocol: 0,
            dpi: None,
            signatures: Vec::new(),
        });
    }
    let dpi = request.dpi_evidence.as_ref().map(|dpi| DpiEvidence {
        protocol: dpi.attributes.get("protocol").map_or("", String::as_str),
        application_protocol: dpi
            .attributes
            .get("application_protocol")
            .map(String::as_str),
        source: dpi.source.as_str(),
        confidence: dpi
            .attributes
            .get("confidence")
            .and_then(|value| value.parse().ok())
            .unwrap_or(1.0),
    });
    let signatures = request
        .signature_evidence
        .iter()
        .map(|sig| SignatureApplicationMatch {
            application_id: sig.application_id.clone(),
            confidence: sig.confidence,
            signature_hits: sig.signature_hits,
        })
        .collect();
    fixture_classification(&ClassificationInput {
        domain: request.domain.as_deref(),
        remote_ip: request
            .remote_ip
            .as_deref()
            .and_then(|value| value.parse().ok())
            .unwrap_or(unspecified),
        remote_asn: request.remote_asn,
        remote_port: request.remote_port.unwrap_or(0),
        protocol: request
            .protocol
            .as_deref()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0),
        dpi,
        signatures,
    })
}

#[cfg(test)]
fn fixture_classification(input: &ClassificationInput<'_>) -> ClassificationResult {
    if let Some(signature) = input.signatures.first() {
        let dpi_protocol = input.dpi.map(|dpi| dpi.protocol);
        return fixture_signature_classification(signature, dpi_protocol);
    }
    let domain = input.domain.unwrap_or_default().to_ascii_lowercase();
    let dpi_protocol = input.dpi.map(|d| d.protocol.to_ascii_lowercase());
    let dpi_app = input
        .dpi
        .and_then(|d| d.application_protocol.map(str::to_ascii_lowercase));

    let (organization, application, traffic_class, traffic_role) =
        if domain.contains("youtube.com") || domain.contains("googlevideo.com") {
            (Some("google"), Some("youtube"), "streaming", None)
        } else if domain.contains("netflix.com") {
            (Some("netflix"), Some("netflix"), "streaming", None)
        } else if domain.contains("openai.com") {
            (Some("openai"), Some("openai"), "ai", None)
        } else if domain.contains("tracker") || domain.contains("hdtime.org") {
            (None, None, "p2p", Some("tracker_service".to_owned()))
        } else if dpi_protocol.as_deref() == Some("jellyfin") {
            (
                Some("selfhost"),
                Some("selfhost_jellyfin"),
                "streaming",
                None,
            )
        } else if dpi_protocol.as_deref() == Some("bittorrent") {
            (None, None, "p2p", None)
        } else if dpi_app.as_deref() == Some("youtube") {
            (Some("google"), Some("youtube"), "streaming", None)
        } else if dpi_app.as_deref() == Some("netflix") {
            (Some("netflix"), Some("netflix"), "streaming", None)
        } else {
            (None, None, "unknown", None)
        };

    let protocol = dpi_protocol.map(|proto| ProtocolClassification {
        id: proto,
        confidence: 1.0,
    });

    let mut evidence = Vec::new();
    if application.is_some()
        && (domain.contains("youtube.com")
            || domain.contains("googlevideo.com")
            || domain.contains("netflix.com")
            || domain.contains("openai.com"))
    {
        evidence.push(ClassificationEvidence {
            evidence_type: "domain_suffix".to_owned(),
            value: domain,
            source: "test-fixture".to_owned(),
            weight: 1.0,
        });
    } else if let Some(app) = dpi_app
        .as_deref()
        .filter(|a| matches!(*a, "youtube" | "netflix"))
    {
        evidence.push(ClassificationEvidence {
            evidence_type: "ndpi_application".to_owned(),
            value: app.to_owned(),
            source: "ndpi".to_owned(),
            weight: 1.0,
        });
    } else if !domain.is_empty() && (domain.contains("tracker") || domain.contains("hdtime.org")) {
        evidence.push(ClassificationEvidence {
            evidence_type: "domain_suffix".to_owned(),
            value: domain,
            source: "test-fixture".to_owned(),
            weight: 1.0,
        });
    }
    if let Some(dpi) = input.dpi {
        evidence.push(ClassificationEvidence {
            evidence_type: "dpi".to_owned(),
            value: dpi.protocol.to_owned(),
            source: dpi.source.to_owned(),
            weight: 1.0,
        });
    }

    ClassificationResult {
        organization: organization.map(|id| EntityClassification {
            id: id.to_owned(),
            confidence: 1.0,
        }),
        application: application.map(|id| EntityClassification {
            id: id.to_owned(),
            confidence: 1.0,
        }),
        traffic_class: Some(TrafficClassClassification {
            id: traffic_class.to_owned(),
            confidence: if traffic_class == "unknown" { 0.0 } else { 1.0 },
        }),
        traffic_role,
        protocol,
        evidence,
    }
}

#[cfg(test)]
fn fixture_metadata(kind: EntityKind, id: &str) -> Option<EntityMetadata> {
    let (name, icon_domain, local_fallback, organization_id) = match (kind, id) {
        (EntityKind::Application, "xiaohongshu") => {
            ("Xiaohongshu", None, Some("xiaohongshu"), Some("xingyin"))
        }
        (EntityKind::Organization, "xingyin") => ("Xingyin", Some("xiaohongshu.com"), None, None),
        _ => return None,
    };
    Some(EntityMetadata {
        id: id.to_owned(),
        name: name.to_owned(),
        icon: IconMetadata {
            domain: icon_domain.map(str::to_owned),
            fallback_domains: Vec::new(),
            local_fallback: local_fallback.map(str::to_owned),
        },
        organization_id: organization_id.map(str::to_owned),
    })
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

pub struct ClassifierdSignatureMatcher {
    handle: ClassifierHandle,
}

impl ClassifierdSignatureMatcher {
    #[must_use]
    pub fn new(handle: ClassifierHandle) -> Self {
        Self { handle }
    }
}

fn sample_request_payload_bytes(request: &FlowSampleMatchRequest) -> usize {
    request
        .packets
        .iter()
        .map(|packet| packet.payload.len() + packet.payload_b64.as_ref().map_or(0, String::len))
        .sum()
}

fn chunk_sample_match_requests(
    requests: Vec<FlowSampleMatchRequest>,
) -> Vec<Vec<FlowSampleMatchRequest>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;
    for request in requests {
        let entry_bytes = sample_request_payload_bytes(&request);
        if !current.is_empty()
            && (current.len() >= MAX_SAMPLE_MATCH_BATCH_ENTRIES
                || current_bytes.saturating_add(entry_bytes) > MAX_SAMPLE_MATCH_BATCH_BYTES)
        {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(entry_bytes);
        current.push(request);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn build_sample_match_request(
    key: &FlowSampleKey,
    packets: &[SamplePacket],
    use_payload_b64: bool,
) -> FlowSampleMatchRequest {
    FlowSampleMatchRequest {
        flow: netqmon_classifier_client::FlowSampleKey {
            client_ip: ip_text(&key.client_ip),
            client_port: u16::try_from(key.client_port).unwrap_or(0),
            remote_ip: ip_text(&key.remote_ip),
            remote_port: u16::try_from(key.remote_port).unwrap_or(0),
            protocol: flow_protocol(key.protocol),
            first_seen_unix_ms: key.first_seen_unix_ms,
        },
        packets: packets
            .iter()
            .map(|packet| {
                let (payload, payload_b64) = if use_payload_b64 && !packet.payload.is_empty() {
                    (
                        Vec::new(),
                        Some(base64::engine::general_purpose::STANDARD.encode(&packet.payload)),
                    )
                } else {
                    (packet.payload.clone(), None)
                };
                WireSamplePacketInput {
                    direction: if packet.direction == 2 {
                        SamplePacketDirection::Download
                    } else {
                        SamplePacketDirection::Upload
                    },
                    captured_length: packet.captured_length,
                    payload,
                    payload_b64,
                }
            })
            .collect(),
    }
}

impl SignatureMatcher for ClassifierdSignatureMatcher {
    fn match_sample(
        &self,
        key: &FlowSampleKey,
        packets: &[SamplePacket],
    ) -> Vec<SignatureApplicationMatch> {
        let request =
            build_sample_match_request(key, packets, self.handle.client.supports_payload_b64());
        self.handle
            .match_flow_samples(request)
            .unwrap_or_else(|error| {
                tracing::debug!(%error, "classifierd sample matching skipped");
                Vec::new()
            })
    }

    fn match_samples_batch(
        &self,
        samples: &[(&FlowSampleKey, &[SamplePacket])],
    ) -> Vec<Vec<SignatureApplicationMatch>> {
        if samples.is_empty() {
            return Vec::new();
        }
        let use_payload_b64 = self.handle.client.supports_payload_b64();
        let requests = samples
            .iter()
            .map(|(key, packets)| build_sample_match_request(key, packets, use_payload_b64))
            .collect();
        self.handle
            .match_samples_batch(requests)
            .into_iter()
            .map(|result| match result {
                Ok(matched) => matched
                    .matches
                    .into_iter()
                    .map(map_signature_match)
                    .collect(),
                Err(error) => {
                    tracing::debug!(
                        code = %error.code,
                        message = %error.message,
                        "classifierd sample matching skipped for entry"
                    );
                    Vec::new()
                }
            })
            .collect()
    }
}

fn flow_protocol(protocol: u32) -> String {
    match protocol {
        6 => "tcp".to_owned(),
        17 => "udp".to_owned(),
        other => other.to_string(),
    }
}

fn ip_text(bytes: &[u8]) -> String {
    match bytes {
        [a, b, c, d] => std::net::Ipv4Addr::new(*a, *b, *c, *d).to_string(),
        bytes if bytes.len() == 16 => {
            let octets: [u8; 16] = bytes.try_into().expect("length checked");
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => String::new(),
    }
}

fn map_signature_match(matched: WireFlowSampleApplicationMatch) -> SignatureApplicationMatch {
    SignatureApplicationMatch {
        application_id: matched.application_id,
        confidence: matched.confidence,
        signature_hits: matched.signature_hits,
    }
}

fn signature_evidence(
    signatures: &[SignatureApplicationMatch],
) -> Vec<ApplicationSignatureEvidence> {
    signatures
        .iter()
        .map(|matched| ApplicationSignatureEvidence {
            application_id: matched.application_id.clone(),
            source: "payload_signature".to_owned(),
            confidence: matched.confidence,
            signature_hits: matched.signature_hits,
        })
        .collect()
}

#[cfg(test)]
fn fixture_signature_matches(request: &FlowSampleMatchRequest) -> Vec<SignatureApplicationMatch> {
    const HONOR_OF_KINGS: [u8; 4] = [0x33, 0x66, 0x00, 0x0b];
    let hit = request
        .packets
        .iter()
        .any(|packet| fixture_l4_payload(&packet.payload).starts_with(&HONOR_OF_KINGS));
    if hit {
        vec![SignatureApplicationMatch {
            application_id: "honor_of_kings".to_owned(),
            confidence: 0.95,
            signature_hits: 1,
        }]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
fn fixture_l4_payload(raw: &[u8]) -> &[u8] {
    let Some(&first) = raw.first() else {
        return &[];
    };
    let (header_len, transport) = match first >> 4 {
        4 if raw.len() >= 20 => (usize::from(raw[0] & 0x0f) * 4, raw[9]),
        6 if raw.len() >= 40 => (40, raw[6]),
        _ => return &[],
    };
    if header_len > raw.len() || header_len + 20 > raw.len() {
        return &[];
    }
    match transport {
        6 => {
            let offset = usize::from(raw[header_len + 12] >> 4) * 4;
            if header_len + offset <= raw.len() {
                &raw[header_len + offset..]
            } else {
                &[]
            }
        }
        17 if header_len + 8 <= raw.len() => &raw[header_len + 8..],
        _ => &[],
    }
}

fn map_metadata(value: WireMetadata) -> EntityMetadata {
    EntityMetadata {
        id: value.id,
        name: value.name,
        icon: IconMetadata {
            domain: value.icon_domain,
            fallback_domains: value.fallback_domains,
            local_fallback: value.local_fallback,
        },
        organization_id: value.organization_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_context(generation: u64) -> RuleContext {
        RuleContext {
            instance_id: "test-instance".to_owned(),
            rule_generation: generation,
            entitlement_epoch: 1,
            rule_version: "test-version".to_owned(),
            rule_revision: format!("revision-{generation}"),
            edition: "community".to_owned(),
        }
    }

    #[test]
    fn observes_and_updates_rule_context() {
        let handle = ClassifierHandle::test_default();
        let first = rule_context(1);
        handle.observe_rule_context(Some(first.clone()));
        assert_eq!(handle.rule_context(), Some(first));

        let second = rule_context(2);
        handle.observe_rule_context(Some(second.clone()));
        assert_eq!(handle.rule_context(), Some(second));
    }

    #[test]
    fn classify_many_sends_single_batch_request() {
        let mut handle = ClassifierHandle::test_default();
        handle.test_mode = false;
        let inputs = ["a.example", "b.example", "c.example"].map(|domain| ClassificationInput {
            domain: Some(domain),
            remote_ip: "192.0.2.1".parse().unwrap(),
            remote_asn: None,
            remote_port: 443,
            protocol: 6,
            dpi: None,
            signatures: Vec::new(),
        });

        let results = handle.classify_many(&inputs);

        assert_eq!(results.len(), 3);
        assert_eq!(
            handle
                .test_classify_batch_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn signature_evidence_forwards_independent_hit_counts() {
        let evidence = signature_evidence(&[SignatureApplicationMatch {
            application_id: "sig_beta".to_owned(),
            confidence: 0.9,
            signature_hits: 3,
        }]);
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].application_id, "sig_beta");
        assert_eq!(evidence[0].signature_hits, 3);
    }

    #[test]
    fn wire_signature_matches_preserve_hit_counts() {
        let mapped = map_signature_match(WireFlowSampleApplicationMatch {
            application_id: "sig_beta".to_owned(),
            confidence: 0.9,
            signature_hits: 3,
        });
        assert_eq!(mapped.application_id, "sig_beta");
        assert_eq!(mapped.signature_hits, 3);
    }

    #[test]
    fn match_samples_batch_chunks_at_entry_and_byte_limits_and_aligns_results() {
        use std::{
            io::{BufRead, BufReader, Write},
            os::unix::net::UnixListener,
        };

        let make_req = |port: u16, payload_len: usize| FlowSampleMatchRequest {
            flow: netqmon_classifier_client::FlowSampleKey {
                client_ip: "192.0.2.1".to_owned(),
                client_port: port,
                remote_ip: "198.51.100.1".to_owned(),
                remote_port: 443,
                protocol: "tcp".to_owned(),
                first_seen_unix_ms: 1_000,
            },
            packets: vec![WireSamplePacketInput {
                direction: SamplePacketDirection::Upload,
                captured_length: u32::try_from(payload_len).unwrap(),
                payload: vec![0xaa; payload_len],
                payload_b64: None,
            }],
        };

        let entry_chunks =
            chunk_sample_match_requests((0..129u16).map(|i| make_req(40_000 + i, 8)).collect());
        assert_eq!(entry_chunks.len(), 2);
        assert_eq!(entry_chunks[0].len(), 128);
        assert_eq!(entry_chunks[1].len(), 1);

        let byte_chunks = chunk_sample_match_requests(vec![
            make_req(1, 1024 * 1024),
            make_req(2, 1024 * 1024),
            make_req(3, 1024 * 1024),
        ]);
        assert_eq!(byte_chunks.len(), 2);
        assert_eq!(byte_chunks[0].len(), 2);
        assert_eq!(byte_chunks[1].len(), 1);

        let temp = tempfile::tempdir().unwrap();
        let socket_path = temp.path().join("sample-batch.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut batch_sizes = Vec::new();
            if let Ok((stream, _)) = listener.accept() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let req: netqmon_classifier_client::ClientRequest =
                        serde_json::from_str(&line).unwrap();
                    let (request_id, request) = match req {
                        netqmon_classifier_client::ClientRequest::Handshake {
                            request_id,
                            handshake,
                        } => {
                            let resp = netqmon_classifier_client::ServerResponse::Handshake {
                                request_id,
                                handshake: netqmon_classifier_client::Handshake {
                                    min_protocol_version: 1,
                                    max_protocol_version: 1,
                                    capabilities: handshake.capabilities,
                                    max_frame_bytes: 4 * 1024 * 1024,
                                },
                                accepted: true,
                                error: None,
                            };
                            writeln!(writer, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                            writer.flush().unwrap();
                            continue;
                        }
                        netqmon_classifier_client::ClientRequest::MatchFlowSamplesBatch {
                            request_id,
                            request,
                        } => (request_id, request),
                        other => panic!("unexpected request: {other:?}"),
                    };
                    batch_sizes.push(request.entries.len());
                    let entries = request
                        .entries
                        .iter()
                        .map(|entry| FlowSampleMatchResult {
                            matches: vec![WireFlowSampleApplicationMatch {
                                application_id: format!("app_{}", entry.flow.client_port),
                                confidence: 0.95,
                                signature_hits: 1,
                            }],
                        })
                        .collect();
                    let resp = netqmon_classifier_client::ServerResponse::MatchFlowSamplesBatch {
                        request_id,
                        result: netqmon_classifier_client::FlowSampleMatchBatchResult {
                            entries,
                            errors: Vec::new(),
                            rule_context: None,
                        },
                    };
                    writeln!(writer, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
                    writer.flush().unwrap();
                }
            }
            batch_sizes
        });

        let handle = ClassifierHandle::connect(socket_path).unwrap();
        let batch_32 =
            handle.match_samples_batch((0..32u16).map(|i| make_req(50_000 + i, 4)).collect());
        assert_eq!(batch_32.len(), 32);
        assert_eq!(handle.match_samples_batch_call_count(), 1);
        for (i, res) in batch_32.into_iter().enumerate() {
            let matched = res.unwrap();
            assert_eq!(
                matched.matches[0].application_id,
                format!("app_{}", 50_000 + i)
            );
        }

        let batch_130 =
            handle.match_samples_batch((0..130u16).map(|i| make_req(51_000 + i, 4)).collect());
        assert_eq!(batch_130.len(), 130);
        assert_eq!(handle.match_samples_batch_call_count(), 3);
        for (i, res) in batch_130.into_iter().enumerate() {
            let matched = res.unwrap();
            assert_eq!(
                matched.matches[0].application_id,
                format!("app_{}", 51_000 + i)
            );
        }

        drop(handle);
        assert_eq!(server.join().unwrap(), vec![32, 128, 2]);
    }

    #[test]
    fn metadata_cache_rejects_stale_epoch_insert_after_clear() {
        let mut cache = MetadataCache::default();
        let (hit, pre_epoch) = cache.get(EntityKind::Application, "youtube");
        assert!(hit.is_none());

        // Rule reload clears cache and advances epoch while an older RPC is in flight.
        cache.clear();
        cache.insert_if_epoch(pre_epoch, EntityKind::Application, "youtube", None);

        let (after_stale, current_epoch) = cache.get(EntityKind::Application, "youtube");
        assert!(after_stale.is_none());
        assert_ne!(current_epoch, pre_epoch);

        cache.insert_if_epoch(current_epoch, EntityKind::Application, "youtube", None);
        let (cached_miss, _) = cache.get(EntityKind::Application, "youtube");
        assert_eq!(cached_miss, Some(None));
    }
}
