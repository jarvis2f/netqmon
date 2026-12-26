//! A lightweight, synchronous client for the netqmon local classifier IPC.
//!
//! The public DTOs in this crate deliberately mirror the versioned JSON wire
//! protocol.  This crate contains neither a rule engine nor any rule package
//! loading, decryption, or indexing code.

mod quality;
pub use quality::{QualityEvent, QualityResult, QualityStream, QualityWindow};

use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The version understood by both ends of this IPC protocol.
pub const PROTOCOL_VERSION: u32 = 1;
const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const LEGACY_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Handshake {
    pub min_protocol_version: u32,
    pub max_protocol_version: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub max_frame_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleContext {
    pub instance_id: String,
    pub rule_generation: u64,
    pub entitlement_epoch: u64,
    pub rule_version: String,
    pub rule_revision: String,
    pub edition: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleExpectation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_exact: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Default location used by [`ClassifierClientConfig`].
pub const DEFAULT_SOCKET_PATH: &str = "/run/netqmon/classifierd.sock";

/// One flow to classify.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationRequest {
    /// Caller-chosen identifier for correlating this entry with its result.
    pub entry_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub domain_only: bool,
    /// Observed domain name, when available.
    pub domain: Option<String>,
    /// Remote IP address in textual form, when available.
    pub remote_ip: Option<String>,
    /// Remote autonomous system number, when available.
    pub remote_asn: Option<u32>,
    /// Remote transport port, when available.
    pub remote_port: Option<u16>,
    /// Observed transport or application protocol, when available.
    pub protocol: Option<String>,
    /// SHA-256 digest of the observed favicon, when available.
    pub favicon_sha256: Option<String>,
    /// Optional evidence produced by a DPI component.
    pub dpi_evidence: Option<DpiEvidence>,
    /// Device observations to match inside the private classifier.
    #[serde(default)]
    pub device_evidence: Vec<DeviceEvidenceInput>,
    /// Application matches produced by the local payload-signature engine
    /// from bounded flow samples. Each entry is high-confidence evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_evidence: Vec<ApplicationSignatureEvidence>,
}

/// One application identified from sampled packet payloads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApplicationSignatureEvidence {
    /// Stable identifier of the matched application.
    pub application_id: String,
    /// Component that supplied the evidence, for example `payload_signature`.
    pub source: String,
    /// Confidence assigned to this match.
    pub confidence: f64,
    /// Independent signatures that matched this application. Defaults to one
    /// for older classifiers that emit one entry per signature.
    #[serde(default = "default_signature_hits", skip_serializing_if = "is_one")]
    pub signature_hits: u32,
}

const fn default_signature_hits() -> u32 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_one(value: &u32) -> bool {
    *value == 1
}

/// One normalized device observation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvidenceInput {
    pub field: String,
    pub text: Option<String>,
    pub sequence: Option<Vec<u32>>,
}

/// One device fingerprint or private dataset match.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceEvidenceResult {
    pub source: String,
    pub field: String,
    pub value: String,
    pub confidence: f64,
    pub rule_id: Option<String>,
    pub priority: i32,
    pub metadata: BTreeMap<String, String>,
}

/// A set of independent classifications.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationBatchRequest {
    /// Flows to classify.
    pub entries: Vec<ClassificationRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rule_context: Option<RuleExpectation>,
}

/// Structured evidence supplied by DPI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DpiEvidence {
    /// Component that supplied the evidence.
    pub source: String,
    /// Signals observed by that component.
    pub signals: Vec<String>,
    /// Additional string-valued attributes, ordered for stable JSON output.
    pub attributes: BTreeMap<String, String>,
}

/// The result for one requested flow.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationResult {
    /// Identifier copied from the corresponding request entry.
    pub entry_id: String,
    /// Identified organization, if any.
    pub organization: Option<ClassifiedEntity>,
    /// Identified application, if any.
    pub application: Option<ClassifiedEntity>,
    /// Traffic classification, if any.
    pub traffic_class: Option<ClassifiedEntity>,
    /// Traffic role, if any.
    pub traffic_role: Option<String>,
    /// Classified protocol, if any.
    pub protocol: Option<ClassifiedEntity>,
    /// Evidence supporting the classification.
    pub evidence: Vec<ClassificationEvidence>,
    #[serde(default)]
    pub device_evidence: Vec<DeviceEvidenceResult>,
    /// Per-entry failure. Other output fields remain available when applicable.
    pub error: Option<ClassificationError>,
}

/// A classified value and the confidence assigned to it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassifiedEntity {
    /// Stable identifier of the classified entity.
    pub id: String,
    /// Confidence assigned to this entity.
    pub confidence: f64,
}

/// One structured fact used to support a classification.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationEvidence {
    /// Kind of evidence, such as a domain match or DPI signal.
    pub evidence_type: String,
    /// Evidence value as observed.
    pub value: String,
    /// Component or data source that supplied this evidence.
    pub source: String,
    /// Relative weight assigned to this evidence.
    pub weight: f64,
}

/// Kind of entity whose display metadata is requested.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    /// An end-user application or service.
    Application,
    /// An organization that owns or operates applications.
    Organization,
}

/// Public display metadata for a known entity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntityMetadata {
    /// Stable entity identifier.
    pub id: String,
    /// Human-readable entity name.
    pub name: String,
    /// Primary domain from which a client may obtain an icon.
    pub icon_domain: Option<String>,
    /// Alternate icon domains, in preference order.
    pub fallback_domains: Vec<String>,
    /// Local fallback icon identifier, when one is packaged with the client.
    pub local_fallback: Option<String>,
    /// Organization that owns the application, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
}

/// A batch result whose entries align by `entry_id`, not positional order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClassificationBatchResult {
    /// One result for each processed request entry.
    pub entries: Vec<ClassificationResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_context: Option<RuleContext>,
}

/// A failure associated with a single classification entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassificationError {
    /// Stable, machine-readable error code.
    pub code: String,
    /// Human-readable error description.
    pub message: String,
}

/// Classifier liveness and readiness information.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassifierHealth {
    /// Whether the service can accept classification requests.
    pub ready: bool,
    /// Optional detail intended for diagnostics.
    pub detail: Option<String>,
}

/// Identity of the running classifier implementation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassifierVersion {
    /// Classifier implementation version.
    pub version: String,
    /// Optional build identifier or revision.
    pub build: Option<String>,
}

/// Identity of the rule set currently used by the classifier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuleVersion {
    /// Rule-set version.
    pub version: String,
    /// Optional content digest or revision.
    pub revision: Option<String>,
}

/// Rule-set statistics owned and reported by the classifier.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleStats {
    /// Number of known applications.
    pub application_count: u64,
    /// Number of self-hosted applications.
    pub selfhost_application_count: u64,
    /// Number of client fingerprint rules.
    pub client_count: u64,
    /// Number of protocol rules.
    pub protocol_count: u64,
    /// Active rule-set version.
    pub rule_version: String,
    /// Rule-set last update time in Unix milliseconds.
    pub updated_at_unix_ms: u64,
    /// Number of valid flow-sample matching requests received by the classifier.
    pub sample_match_requests: u64,
    /// Number of flow-sample matching requests with at least one signature hit.
    pub signature_match_count: u64,
    /// Number of application matches returned by signature matching.
    pub signature_match_application_count: u64,
}

/// The one Cloud-selected artifact an installation may activate.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AllowedRule {
    pub artifact_id: String,
    pub rule_version: String,
    pub edition: String,
}

/// Public cryptographic identity used to seal authorization keys to a classifier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassifierIdentity {
    pub key_id: String,
    pub public_key: String,
}

/// A short-lived authorization lease delivered by Collector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntitlementLease {
    pub edition: String,
    pub license_status: String,
    pub lease_valid_until: i64,
    pub allowed_rule: Option<AllowedRule>,
    pub cloud_api_url: String,
    /// Device credential is transported over the protected local socket and
    /// retained in memory only by classifierd.
    pub installation_credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_rule_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_entitlement: Option<String>,
}

/// Public authorization state. Credentials are intentionally never returned.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassifierEntitlement {
    pub edition: String,
    pub license_status: String,
    pub lease_valid_until: Option<i64>,
    pub rule_version: Option<String>,
}

/// Direction of one sampled packet relative to the observed client.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SamplePacketDirection {
    /// Client to remote.
    Upload,
    /// Remote to client.
    Download,
}

/// Canonical identity of the flow the sampled packets belong to.
/// Matching itself derives transport and ports from the packet bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleKey {
    /// Textual client IP address.
    pub client_ip: String,
    /// Client transport port.
    pub client_port: u16,
    /// Textual remote IP address.
    pub remote_ip: String,
    /// Remote transport port.
    pub remote_port: u16,
    /// Transport protocol, `tcp` or `udp`.
    pub protocol: String,
    /// Flow creation time in Unix milliseconds.
    pub first_seen_unix_ms: u64,
}

/// One bounded packet capture belonging to a sampled flow.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SamplePacketInput {
    /// Direction relative to the observed client.
    pub direction: SamplePacketDirection,
    /// Captured bytes, equal to the payload length.
    pub captured_length: u32,
    /// Raw packet bytes starting at the IPv4/IPv6 header (no Ethernet
    /// header), possibly truncated. Memory-only input: never persisted,
    /// logged, or forwarded beyond the local classifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleMatchBatchRequest {
    pub entries: Vec<FlowSampleMatchRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rule_context: Option<RuleExpectation>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleMatchBatchResult {
    pub entries: Vec<FlowSampleMatchResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<Option<ClassificationError>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_context: Option<RuleContext>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MetadataBatchRequest {
    pub kind: EntityKind,
    pub ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MetadataBatchResult {
    pub entries: Vec<Option<EntityMetadata>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_context: Option<RuleContext>,
}

/// Bounded packets of one flow to match against Pro payload signatures.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleMatchRequest {
    /// Flow the packets belong to.
    pub flow: FlowSampleKey,
    /// Sampled packets, subject to the sampling budget limits.
    pub packets: Vec<SamplePacketInput>,
}

/// One application matched from the sampled packets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleApplicationMatch {
    /// Stable identifier of the matched application.
    pub application_id: String,
    /// Confidence assigned to the match.
    pub confidence: f64,
    /// Independent signatures that matched this application. Defaults to one
    /// for older classifiers that emit one match per signature.
    #[serde(default = "default_signature_hits", skip_serializing_if = "is_one")]
    pub signature_hits: u32,
}

/// Signature-matching result for one flow.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FlowSampleMatchResult {
    /// Distinct applications whose signatures matched, in match order.
    pub matches: Vec<FlowSampleApplicationMatch>,
}

/// A request sent by an IPC client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientRequest {
    Handshake {
        request_id: String,
        handshake: Handshake,
    },
    /// Classify multiple flow entries.
    ClassifyBatch {
        /// Client-generated correlation identifier.
        request_id: String,
        /// Batch to classify.
        request: ClassificationBatchRequest,
    },
    /// Match bounded flow samples against Pro payload signatures.
    MatchFlowSamples {
        /// Client-generated correlation identifier.
        request_id: String,
        /// Flow sample to match.
        request: FlowSampleMatchRequest,
    },
    MatchFlowSamplesBatch {
        request_id: String,
        request: FlowSampleMatchBatchRequest,
    },
    MetadataBatch {
        request_id: String,
        request: MetadataBatchRequest,
    },
    /// Read liveness and readiness information.
    Health {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    /// Read the classifier implementation version.
    Version {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    /// Read the active rule-set version.
    RuleVersion {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    /// Read the rule-set statistics owned by the classifier.
    RuleStats {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    /// Ask the classifier to reload its rule set and report the result.
    ReloadRules {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    /// Read public display metadata for a known entity.
    Metadata {
        /// Client-generated correlation identifier.
        request_id: String,
        /// Kind of entity to look up.
        kind: EntityKind,
        /// Stable entity identifier to look up.
        id: String,
    },
    /// Read the classifier's local cryptographic identity for rule key sealing.
    Identity {
        /// Client-generated correlation identifier.
        request_id: String,
    },
    EvaluateQualityCongestion {
        request_id: String,
        installation_id: String,
        streams: Vec<QualityStream>,
    },
    /// Apply a Cloud authorization lease.
    ApplyEntitlement {
        request_id: String,
        entitlement: EntitlementLease,
    },
    /// Read the current authorization state.
    EntitlementStatus { request_id: String },
}

/// A response sent by an IPC server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerResponse {
    Handshake {
        request_id: String,
        handshake: Handshake,
        accepted: bool,
        error: Option<String>,
    },
    /// Completed classification batch.
    ClassificationBatch {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Per-entry classification results.
        result: ClassificationBatchResult,
    },
    /// Signature-matching result for a flow sample.
    FlowSampleMatch {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Applications matched from the sampled packets.
        result: FlowSampleMatchResult,
    },
    MatchFlowSamplesBatch {
        request_id: String,
        result: FlowSampleMatchBatchResult,
    },
    MetadataBatch {
        request_id: String,
        result: MetadataBatchResult,
    },
    /// Health response.
    Health {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Current classifier health.
        health: ClassifierHealth,
    },
    /// Classifier version response.
    Version {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Running classifier version.
        version: ClassifierVersion,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_context: Option<RuleContext>,
    },
    /// Rule-set version response.
    RuleVersion {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Active rule-set version.
        version: RuleVersion,
    },
    /// Rule-set statistics response.
    RuleStats {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Rule-set statistics reported by the classifier.
        stats: RuleStats,
    },
    /// Rule reload completed and the fresh statistics are reported.
    ReloadRules {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Rule-set statistics after the reload.
        stats: RuleStats,
    },
    /// Public display metadata for an entity, when known.
    Metadata {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Requested entity metadata, if the entity is known.
        metadata: Option<EntityMetadata>,
    },
    QualityCongestion {
        request_id: String,
        results: Vec<QualityResult>,
    },
    /// The lease was accepted for asynchronous rule activation.
    EntitlementApplied {
        request_id: String,
        entitlement: ClassifierEntitlement,
    },
    /// Current authorization state.
    EntitlementStatus {
        request_id: String,
        entitlement: ClassifierEntitlement,
    },
    /// Response with the classifier's cryptographic identity.
    Identity {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Public identity of this running classifier.
        identity: ClassifierIdentity,
    },
    /// Failure that applies to the complete IPC request.
    Error {
        /// Identifier copied from the corresponding client request.
        request_id: String,
        /// Stable, machine-readable error code.
        code: String,
        /// Human-readable error description.
        message: String,
    },
}

/// Configuration for a [`ClassifierClient`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClassifierClientConfig {
    /// Path of the classifier's Unix domain socket.
    pub socket_path: PathBuf,
    /// Maximum time to wait while establishing a Unix socket connection.
    pub connect_timeout: Duration,
    /// Maximum time to wait for a complete NDJSON response line.
    pub read_timeout: Duration,
    /// Maximum time to wait while writing one NDJSON request line.
    pub write_timeout: Duration,
    /// Largest accepted request or response line, excluding its trailing newline.
    pub max_line_bytes: usize,
}

impl Default for ClassifierClientConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            max_line_bytes: 1024 * 1024,
        }
    }
}

/// The stage of an IPC operation that exceeded its configured timeout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeoutOperation {
    /// Establishing the Unix socket connection.
    Connect,
    /// Writing the NDJSON request.
    Write,
    /// Reading the NDJSON response.
    Read,
}

/// Errors returned by [`ClassifierClient`].
#[derive(Debug, Error)]
pub enum ClassifierClientError {
    /// The supplied client configuration is invalid.
    #[error("invalid classifier client configuration: {message}")]
    Configuration {
        /// Description of the invalid configuration.
        message: String,
    },
    /// A connection to the Unix socket could not be established.
    #[error("failed to connect to classifier socket {path}: {source}")]
    Connect {
        /// Socket path that could not be connected.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
    /// An IPC stage exceeded its configured timeout.
    #[error("classifier {operation:?} operation exceeded timeout of {timeout:?}")]
    Timeout {
        /// Timed-out stage.
        operation: TimeoutOperation,
        /// Configured timeout for that stage.
        timeout: Duration,
    },
    /// An operating-system error occurred after connecting.
    #[error("classifier {operation} failed: {source}")]
    Io {
        /// Human-readable I/O operation name.
        operation: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
    /// The peer sent malformed, oversized, mismatched, or unexpected JSON.
    #[error("classifier protocol error: {message}")]
    Protocol {
        /// Description of the protocol violation.
        message: String,
    },
    /// The classifier rejected the request.
    #[error("classifier server error {code}: {message}")]
    Server {
        /// Stable server-provided error code.
        code: String,
        /// Server-provided diagnostic message.
        message: String,
    },
    /// The classifier is reachable but not ready to classify traffic.
    #[error("classifier is not ready{detail}")]
    NotReady {
        /// Optional service-provided detail, including its leading separator.
        detail: String,
    },
}

/// Thread-safe, synchronous client that reuses a healthy Unix socket connection.
pub struct ClassifierClient {
    config: ClassifierClientConfig,
    connection: Mutex<Option<Connection>>,
    request_sequence: AtomicU64,
    negotiated_protocol_version: AtomicU64,
    v1_fallback: AtomicBool,
    supports_payload_b64: AtomicBool,
}

struct Connection {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    quality_pro: bool,
    max_frame_bytes: usize,
}

#[derive(Clone, Copy)]
enum ExpectedResponse {
    ClassificationBatch,
    FlowSampleMatch,
    MatchFlowSamplesBatch,
    Health,
    Version,
    RuleVersion,
    RuleStats,
    ReloadRules,
    Metadata,
    QualityCongestion,
    EntitlementApplied,
    EntitlementStatus,
    Identity,
}

impl ClassifierClient {
    /// Creates a client. Connections are established lazily on the first call.
    ///
    /// # Errors
    ///
    /// Returns [`ClassifierClientError::Configuration`] if a timeout is zero,
    /// the socket path is empty, or the maximum line length cannot be read
    /// safely as an NDJSON limit.
    pub fn new(config: ClassifierClientConfig) -> Result<Self, ClassifierClientError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            connection: Mutex::new(None),
            request_sequence: AtomicU64::new(1),
            negotiated_protocol_version: AtomicU64::new(1),
            v1_fallback: AtomicBool::new(false),
            supports_payload_b64: AtomicBool::new(false),
        })
    }

    /// Returns whether the connected classifier negotiated `payload_b64_v1`.
    #[must_use]
    pub fn supports_payload_b64(&self) -> bool {
        self.supports_payload_b64.load(Ordering::Acquire)
    }

    /// Returns the configuration with which this client was created.
    #[must_use]
    pub fn config(&self) -> &ClassifierClientConfig {
        &self.config
    }

    #[must_use]
    pub fn negotiated_protocol_version(&self) -> u32 {
        u32::try_from(self.negotiated_protocol_version.load(Ordering::Relaxed)).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn v1_fallback(&self) -> bool {
        self.v1_fallback.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn negotiated_max_frame_bytes(&self) -> usize {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(LEGACY_FRAME_BYTES, |c| c.max_frame_bytes)
    }

    /// Classifies a batch of independent flows.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, does not
    /// respond before the configured timeout, violates the IPC protocol, is not
    /// ready, or rejects the batch.
    pub fn classify_batch(
        &self,
        request: ClassificationBatchRequest,
    ) -> Result<ClassificationBatchResult, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::ClassifyBatch {
            request_id,
            request,
        };
        match self.request(&request, ExpectedResponse::ClassificationBatch)? {
            ServerResponse::ClassificationBatch { result, .. } => Ok(result),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Matches bounded flow-sample packets against Pro payload signatures.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, does not
    /// support sample matching, times out, or violates the IPC protocol.
    pub fn match_flow_samples(
        &self,
        request: FlowSampleMatchRequest,
    ) -> Result<FlowSampleMatchResult, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::MatchFlowSamples {
            request_id,
            request,
        };
        match self.request(&request, ExpectedResponse::FlowSampleMatch)? {
            ServerResponse::FlowSampleMatch { result, .. } => Ok(result),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Matches a batch of bounded flow-sample packets against Pro payload signatures.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, does not
    /// support batch sample matching, times out, violates the IPC protocol,
    /// is not ready, or rejects the batch.
    pub fn match_flow_samples_batch(
        &self,
        request: FlowSampleMatchBatchRequest,
    ) -> Result<FlowSampleMatchBatchResult, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::MatchFlowSamplesBatch {
            request_id,
            request,
        };
        match self.request(&request, ExpectedResponse::MatchFlowSamplesBatch)? {
            ServerResponse::MatchFlowSamplesBatch { result, .. } => Ok(result),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Returns liveness information, or [`ClassifierClientError::NotReady`].
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, rejects the request, or reports not-ready.
    pub fn health(&self) -> Result<ClassifierHealth, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::Health { request_id };
        match self.request(&request, ExpectedResponse::Health)? {
            ServerResponse::Health { health, .. } if health.ready => Ok(health),
            ServerResponse::Health { health, .. } => Err(not_ready(health.detail)),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Returns the running classifier implementation version.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, is not ready, or rejects the request.
    pub fn classifier_version(&self) -> Result<ClassifierVersion, ClassifierClientError> {
        self.classifier_version_with_rule_context()
            .map(|(version, _)| version)
    }

    /// Returns the classifier version and the rule context from the same response.
    ///
    /// # Errors
    ///
    /// Returns an error when the version request fails.
    pub fn classifier_version_with_rule_context(
        &self,
    ) -> Result<(ClassifierVersion, Option<RuleContext>), ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::Version { request_id };
        match self.request(&request, ExpectedResponse::Version)? {
            ServerResponse::Version {
                version,
                rule_context,
                ..
            } => Ok((version, rule_context)),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Returns the active rule-set version.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, is not ready, or rejects the request.
    pub fn rule_version(&self) -> Result<RuleVersion, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::RuleVersion { request_id };
        match self.request(&request, ExpectedResponse::RuleVersion)? {
            ServerResponse::RuleVersion { version, .. } => Ok(version),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Reads the rule-set statistics owned by the classifier.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, or is not ready.
    pub fn rule_stats(&self) -> Result<RuleStats, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::RuleStats { request_id };
        match self.request(&request, ExpectedResponse::RuleStats)? {
            ServerResponse::RuleStats { stats, .. } => Ok(stats),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Asks the classifier to reload its rule set and returns the fresh
    /// statistics.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, is not ready, or the reload failed.
    pub fn reload_rules(&self) -> Result<RuleStats, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::ReloadRules { request_id };
        match self.request(&request, ExpectedResponse::ReloadRules)? {
            ServerResponse::ReloadRules { stats, .. } => Ok(stats),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Returns public display metadata for an application or organization.
    ///
    /// # Errors
    ///
    /// Returns an error when the classifier cannot be contacted, times out,
    /// violates the IPC protocol, is not ready, or rejects the request.
    pub fn metadata(
        &self,
        kind: EntityKind,
        id: impl Into<String>,
    ) -> Result<Option<EntityMetadata>, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::Metadata {
            request_id,
            kind,
            id: id.into(),
        };
        match self.request(&request, ExpectedResponse::Metadata)? {
            ServerResponse::Metadata { metadata, .. } => Ok(metadata),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Applies a short-lived entitlement lease.
    ///
    /// # Errors
    /// Returns an error when classifierd is unavailable or rejects the lease.
    pub fn apply_entitlement(
        &self,
        entitlement: EntitlementLease,
    ) -> Result<ClassifierEntitlement, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::ApplyEntitlement {
            request_id,
            entitlement,
        };
        match self.request(&request, ExpectedResponse::EntitlementApplied)? {
            ServerResponse::EntitlementApplied { entitlement, .. } => Ok(entitlement),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Reads classifierd's current entitlement state.
    ///
    /// # Errors
    /// Returns an error when classifierd is unavailable or violates the protocol.
    pub fn entitlement_status(&self) -> Result<ClassifierEntitlement, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::EntitlementStatus { request_id };
        match self.request(&request, ExpectedResponse::EntitlementStatus)? {
            ServerResponse::EntitlementStatus { entitlement, .. } => Ok(entitlement),
            _ => unreachable!("response type was validated"),
        }
    }

    /// Reads classifierd's cryptographic identity for rule key sealing.
    ///
    /// # Errors
    /// Returns an error when classifierd is unavailable or violates the protocol.
    pub fn identity(&self) -> Result<ClassifierIdentity, ClassifierClientError> {
        let request_id = self.next_request_id();
        let request = ClientRequest::Identity { request_id };
        match self.request(&request, ExpectedResponse::Identity)? {
            ServerResponse::Identity { identity, .. } => Ok(identity),
            _ => unreachable!("response type was validated"),
        }
    }

    fn next_request_id(&self) -> String {
        format!(
            "classifier-client-{}",
            self.request_sequence.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Evaluates ordered streams against the peer's opaque checkpoints.
    ///
    /// # Errors
    /// Returns a transport or protocol error, or a server error with code
    /// `classifier_upgrade_required` when the peer did not offer quality support.
    pub fn evaluate_quality_congestion(
        &self,
        installation_id: String,
        streams: Vec<QualityStream>,
    ) -> Result<Vec<QualityResult>, ClassifierClientError> {
        let count = streams.len();
        let request = ClientRequest::EvaluateQualityCongestion {
            request_id: self.next_request_id(),
            installation_id,
            streams,
        };
        match self.request(&request, ExpectedResponse::QualityCongestion)? {
            ServerResponse::QualityCongestion { results, .. } if results.len() == count => {
                Ok(results)
            }
            _ => Err(ClassifierClientError::Protocol {
                message: "quality result count mismatch".into(),
            }),
        }
    }

    #[must_use]
    pub fn supports_quality_pro(&self) -> bool {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|connection| connection.quality_pro)
    }

    fn handshake(&self) -> Result<Connection, ClassifierClientError> {
        let mut connected = Connection::connect(&self.config)?;
        let handshake_id = self.next_request_id();
        let request = ClientRequest::Handshake {
            request_id: handshake_id.clone(),
            handshake: Handshake {
                min_protocol_version: PROTOCOL_VERSION,
                max_protocol_version: PROTOCOL_VERSION,
                capabilities: vec![
                    "classify_batch_v2".into(),
                    "match_flow_samples_batch_v1".into(),
                    "payload_b64_v1".into(),
                    "rule_context_v1".into(),
                ],
                max_frame_bytes: MAX_FRAME_BYTES,
            },
        };
        match connected.exchange(&request, &self.config)? {
            ServerResponse::Handshake {
                request_id,
                handshake,
                accepted: true,
                ..
            } if request_id == handshake_id => {
                self.negotiated_protocol_version
                    .store(u64::from(handshake.max_protocol_version), Ordering::Release);
                self.v1_fallback.store(false, Ordering::Release);
                self.supports_payload_b64.store(
                    handshake
                        .capabilities
                        .iter()
                        .any(|cap| cap == "payload_b64_v1"),
                    Ordering::Release,
                );
                // Legacy peers echo requested capabilities. Only trust an unsolicited offer.
                connected.quality_pro = handshake
                    .capabilities
                    .iter()
                    .any(|cap| cap == "quality_pro_v1");
                connected.max_frame_bytes = if handshake.max_frame_bytes == 0 {
                    LEGACY_FRAME_BYTES
                } else {
                    handshake.max_frame_bytes.min(MAX_FRAME_BYTES)
                };
            }
            ServerResponse::Error {
                request_id, code, ..
            } if request_id == handshake_id && code == "invalid_request" => {
                self.negotiated_protocol_version.store(1, Ordering::Release);
                self.v1_fallback.store(true, Ordering::Release);
                self.supports_payload_b64.store(false, Ordering::Release);
                connected.max_frame_bytes = LEGACY_FRAME_BYTES;
            }
            ServerResponse::Handshake {
                accepted: false,
                error,
                ..
            } => {
                return Err(ClassifierClientError::Protocol {
                    message: format!(
                        "classifier rejected handshake: {}",
                        error.unwrap_or_else(|| "unknown error".into())
                    ),
                });
            }
            ServerResponse::Error { code, message, .. }
                if code == "unsupported_protocol_version" =>
            {
                return Err(ClassifierClientError::Protocol {
                    message: format!("unsupported protocol version: {message}"),
                });
            }
            _ => {
                return Err(ClassifierClientError::Protocol {
                    message: "invalid classifier handshake response".into(),
                });
            }
        }
        Ok(connected)
    }

    fn request(
        &self,
        request: &ClientRequest,
        expected: ExpectedResponse,
    ) -> Result<ServerResponse, ClassifierClientError> {
        let request_id = request_id(request).to_owned();
        let mut connection = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if connection.is_none() {
            *connection = Some(self.handshake()?);
        }

        if matches!(expected, ExpectedResponse::QualityCongestion)
            && !connection.as_ref().is_some_and(|peer| peer.quality_pro)
        {
            return Err(ClassifierClientError::Server {
                code: "classifier_upgrade_required".into(),
                message: "classifier does not offer quality_pro_v1".into(),
            });
        }
        let result = connection
            .as_mut()
            .expect("connection is populated above")
            .exchange(request, &self.config)
            .and_then(|response| validate_response(response, &request_id, expected));
        if result
            .as_ref()
            .is_err_and(ClassifierClientError::invalidates_connection)
        {
            self.supports_payload_b64.store(false, Ordering::Release);
            *connection = None;
        }
        result
    }
}

impl Connection {
    fn connect(config: &ClassifierClientConfig) -> Result<Self, ClassifierClientError> {
        let stream = connect_with_timeout(&config.socket_path, config.connect_timeout)?;
        stream
            .set_read_timeout(Some(config.read_timeout))
            .map_err(|source| ClassifierClientError::Io {
                operation: "setting read timeout",
                source,
            })?;
        stream
            .set_write_timeout(Some(config.write_timeout))
            .map_err(|source| ClassifierClientError::Io {
                operation: "setting write timeout",
                source,
            })?;
        let writer = stream
            .try_clone()
            .map_err(|source| ClassifierClientError::Io {
                operation: "cloning connected socket",
                source,
            })?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
            quality_pro: false,
            max_frame_bytes: config.max_line_bytes.min(LEGACY_FRAME_BYTES),
        })
    }

    fn exchange(
        &mut self,
        request: &ClientRequest,
        config: &ClassifierClientConfig,
    ) -> Result<ServerResponse, ClassifierClientError> {
        let mut encoded =
            serde_json::to_vec(request).map_err(|error| ClassifierClientError::Protocol {
                message: format!("could not serialize request: {error}"),
            })?;
        if encoded.len() > self.max_frame_bytes {
            return Err(ClassifierClientError::Protocol {
                message: format!(
                    "encoded request is {} bytes, exceeding max_line_bytes {}",
                    encoded.len(),
                    self.max_frame_bytes
                ),
            });
        }
        encoded.push(b'\n');
        self.writer.write_all(&encoded).map_err(|source| {
            map_io_error(
                "writing request",
                TimeoutOperation::Write,
                config.write_timeout,
                source,
            )
        })?;
        self.writer.flush().map_err(|source| {
            map_io_error(
                "flushing request",
                TimeoutOperation::Write,
                config.write_timeout,
                source,
            )
        })?;

        let mut line = Vec::new();
        let max_frame_bytes = self.max_frame_bytes;
        let limit = u64::try_from(max_frame_bytes)
            .expect("configuration validation ensures max_line_bytes fits u64")
            + 1;
        let count = self
            .reader
            .by_ref()
            .take(limit)
            .read_until(b'\n', &mut line)
            .map_err(|source| {
                map_io_error(
                    "reading response",
                    TimeoutOperation::Read,
                    config.read_timeout,
                    source,
                )
            })?;
        if count == 0 {
            return Err(ClassifierClientError::Protocol {
                message: "classifier closed the connection before sending a response".into(),
            });
        }
        if count > max_frame_bytes || line.last() != Some(&b'\n') {
            return Err(ClassifierClientError::Protocol {
                message: format!(
                    "classifier response exceeds max_line_bytes {max_frame_bytes} or is not newline-delimited"
                ),
            });
        }
        line.pop();
        serde_json::from_slice(&line).map_err(|error| ClassifierClientError::Protocol {
            message: format!("could not decode classifier response: {error}"),
        })
    }
}

impl ClassifierClientError {
    fn invalidates_connection(&self) -> bool {
        matches!(
            self,
            Self::Timeout { .. } | Self::Io { .. } | Self::Protocol { .. }
        )
    }
}

fn validate_config(config: &ClassifierClientConfig) -> Result<(), ClassifierClientError> {
    if config.socket_path.as_os_str().is_empty() {
        return Err(ClassifierClientError::Configuration {
            message: "socket_path must not be empty".into(),
        });
    }
    if config.connect_timeout.is_zero()
        || config.read_timeout.is_zero()
        || config.write_timeout.is_zero()
    {
        return Err(ClassifierClientError::Configuration {
            message: "connect_timeout, read_timeout, and write_timeout must be non-zero".into(),
        });
    }
    if config.max_line_bytes == 0
        || u64::try_from(config.max_line_bytes)
            .ok()
            .is_none_or(|max_line_bytes| max_line_bytes == u64::MAX)
    {
        return Err(ClassifierClientError::Configuration {
            message: "max_line_bytes must be positive and fit in u64".into(),
        });
    }
    Ok(())
}

fn connect_with_timeout(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, ClassifierClientError> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let path_for_thread = path.to_owned();
    thread::Builder::new()
        .name("netqmon-classifier-connect".into())
        .spawn(move || {
            let _ = sender.send(UnixStream::connect(path_for_thread));
        })
        .map_err(|source| ClassifierClientError::Connect {
            path: path.to_owned(),
            source,
        })?;
    match receiver.recv_timeout(timeout) {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(source)) => Err(ClassifierClientError::Connect {
            path: path.to_owned(),
            source,
        }),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(ClassifierClientError::Timeout {
            operation: TimeoutOperation::Connect,
            timeout,
        }),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(ClassifierClientError::Connect {
            path: path.to_owned(),
            source: io::Error::other("classifier connection worker stopped unexpectedly"),
        }),
    }
}

fn map_io_error(
    operation: &'static str,
    timeout_operation: TimeoutOperation,
    timeout: Duration,
    source: io::Error,
) -> ClassifierClientError {
    if matches!(
        source.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        ClassifierClientError::Timeout {
            operation: timeout_operation,
            timeout,
        }
    } else {
        ClassifierClientError::Io { operation, source }
    }
}

fn request_id(request: &ClientRequest) -> &str {
    match request {
        ClientRequest::Handshake { request_id, .. }
        | ClientRequest::ClassifyBatch { request_id, .. }
        | ClientRequest::MatchFlowSamples { request_id, .. }
        | ClientRequest::MatchFlowSamplesBatch { request_id, .. }
        | ClientRequest::MetadataBatch { request_id, .. }
        | ClientRequest::Health { request_id }
        | ClientRequest::Version { request_id }
        | ClientRequest::RuleVersion { request_id }
        | ClientRequest::RuleStats { request_id }
        | ClientRequest::ReloadRules { request_id }
        | ClientRequest::Metadata { request_id, .. }
        | ClientRequest::Identity { request_id }
        | ClientRequest::EvaluateQualityCongestion { request_id, .. }
        | ClientRequest::ApplyEntitlement { request_id, .. }
        | ClientRequest::EntitlementStatus { request_id } => request_id,
    }
}

fn response_request_id(response: &ServerResponse) -> &str {
    match response {
        ServerResponse::Handshake { request_id, .. }
        | ServerResponse::ClassificationBatch { request_id, .. }
        | ServerResponse::FlowSampleMatch { request_id, .. }
        | ServerResponse::MatchFlowSamplesBatch { request_id, .. }
        | ServerResponse::MetadataBatch { request_id, .. }
        | ServerResponse::Health { request_id, .. }
        | ServerResponse::Version { request_id, .. }
        | ServerResponse::RuleVersion { request_id, .. }
        | ServerResponse::RuleStats { request_id, .. }
        | ServerResponse::ReloadRules { request_id, .. }
        | ServerResponse::Metadata { request_id, .. }
        | ServerResponse::Identity { request_id, .. }
        | ServerResponse::QualityCongestion { request_id, .. }
        | ServerResponse::EntitlementApplied { request_id, .. }
        | ServerResponse::EntitlementStatus { request_id, .. }
        | ServerResponse::Error { request_id, .. } => request_id,
    }
}

fn validate_response(
    response: ServerResponse,
    expected_request_id: &str,
    expected: ExpectedResponse,
) -> Result<ServerResponse, ClassifierClientError> {
    if response_request_id(&response) != expected_request_id {
        return Err(ClassifierClientError::Protocol {
            message: format!(
                "response request_id {:?} does not match request_id {:?}",
                response_request_id(&response),
                expected_request_id
            ),
        });
    }
    if let ServerResponse::Error { code, message, .. } = response {
        return if code == "not_ready" {
            Err(not_ready(Some(message)))
        } else {
            Err(ClassifierClientError::Server { code, message })
        };
    }
    let matches_expected = matches!(
        (&expected, &response),
        (
            ExpectedResponse::ClassificationBatch,
            ServerResponse::ClassificationBatch { .. }
        ) | (
            ExpectedResponse::FlowSampleMatch,
            ServerResponse::FlowSampleMatch { .. }
        ) | (
            ExpectedResponse::MatchFlowSamplesBatch,
            ServerResponse::MatchFlowSamplesBatch { .. }
        ) | (ExpectedResponse::Health, ServerResponse::Health { .. })
            | (ExpectedResponse::Version, ServerResponse::Version { .. })
            | (
                ExpectedResponse::RuleVersion,
                ServerResponse::RuleVersion { .. },
            )
            | (
                ExpectedResponse::RuleStats,
                ServerResponse::RuleStats { .. }
            )
            | (
                ExpectedResponse::ReloadRules,
                ServerResponse::ReloadRules { .. },
            )
            | (ExpectedResponse::Metadata, ServerResponse::Metadata { .. })
            | (ExpectedResponse::Identity, ServerResponse::Identity { .. })
            | (
                ExpectedResponse::QualityCongestion,
                ServerResponse::QualityCongestion { .. }
            )
            | (
                ExpectedResponse::EntitlementApplied,
                ServerResponse::EntitlementApplied { .. }
            )
            | (
                ExpectedResponse::EntitlementStatus,
                ServerResponse::EntitlementStatus { .. }
            )
    );
    if matches_expected {
        Ok(response)
    } else {
        Err(ClassifierClientError::Protocol {
            message: "response type does not match the request type".into(),
        })
    }
}

fn not_ready(detail: Option<String>) -> ClassifierClientError {
    ClassifierClientError::NotReady {
        detail: detail.map_or_else(String::new, |detail| format!(": {detail}")),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        thread,
    };

    use super::*;

    #[test]
    fn sample_packet_input_payload_is_optional_and_compact() {
        let json = r#"{"direction":"upload","captured_length":0}"#;
        let decoded: SamplePacketInput = serde_json::from_str(json).unwrap();
        assert!(decoded.payload.is_empty());
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::json!({
                "direction": "upload",
                "captured_length": 0
            })
        );

        let packet = SamplePacketInput {
            direction: SamplePacketDirection::Upload,
            captured_length: 3,
            payload: vec![0x12, 0x00, 0xff],
            payload_b64: None,
        };
        let encoded = serde_json::to_string(&packet).unwrap();
        let round_trip: SamplePacketInput = serde_json::from_str(&encoded).unwrap();
        assert_eq!(round_trip.payload, packet.payload);
        assert_eq!(round_trip, packet);
    }

    #[test]
    fn protocol_version_and_handshake_round_trip() {
        assert_eq!(PROTOCOL_VERSION, 1);
        let request = ClientRequest::Handshake {
            request_id: "handshake-1".into(),
            handshake: Handshake {
                min_protocol_version: PROTOCOL_VERSION,
                max_protocol_version: PROTOCOL_VERSION,
                capabilities: vec!["classify_batch_v2".into()],
                max_frame_bytes: 4 * 1024 * 1024,
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"type\":\"handshake\""));
        assert_eq!(
            serde_json::from_str::<ClientRequest>(&json).unwrap(),
            request
        );
    }

    #[test]
    fn v1_json_deserializes_with_new_field_defaults() {
        let json = r#"{"entries":[{"entry_id":"legacy-1","domain":null,"remote_ip":null,"remote_asn":null,"remote_port":null,"protocol":null,"favicon_sha256":null,"dpi_evidence":null,"device_evidence":[] }]}"#;
        let batch: ClassificationBatchRequest = serde_json::from_str(json).unwrap();
        assert!(batch.expected_rule_context.is_none());
        assert!(!batch.entries[0].domain_only);
    }

    #[test]
    fn v2_enum_tag_strings_match_protocol() {
        let flow = ClientRequest::MatchFlowSamplesBatch {
            request_id: "flow-batch".into(),
            request: FlowSampleMatchBatchRequest {
                entries: vec![],
                expected_rule_context: None,
            },
        };
        let metadata = ClientRequest::MetadataBatch {
            request_id: "metadata-batch".into(),
            request: MetadataBatchRequest {
                kind: EntityKind::Application,
                ids: vec![],
            },
        };
        assert!(
            serde_json::to_string(&flow)
                .unwrap()
                .contains("\"type\":\"match_flow_samples_batch\"")
        );
        assert!(
            serde_json::to_string(&metadata)
                .unwrap()
                .contains("\"type\":\"metadata_batch\"")
        );
    }

    #[test]
    fn dto_golden_json_matches_classifier_protocol_wire_shape() {
        let request = ClientRequest::ClassifyBatch {
            request_id: "request-42".into(),
            request: ClassificationBatchRequest {
                entries: vec![ClassificationRequest {
                    entry_id: "flow-1".into(),
                    domain_only: false,
                    domain: Some("video.example".into()),
                    remote_ip: Some("203.0.113.10".into()),
                    remote_asn: Some(64_496),
                    remote_port: Some(443),
                    protocol: Some("tls".into()),
                    favicon_sha256: Some("a1b2c3".into()),
                    dpi_evidence: Some(DpiEvidence {
                        source: "nDPI".into(),
                        signals: vec!["sni=video.example".into()],
                        attributes: BTreeMap::from([("ja4".into(), "t13d".into())]),
                    }),
                    device_evidence: vec![DeviceEvidenceInput {
                        field: "hostname".into(),
                        text: Some("device.local".into()),
                        sequence: None,
                    }],
                    signature_evidence: Vec::new(),
                }],
                expected_rule_context: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"type":"classify_batch","request_id":"request-42","request":{"entries":[{"entry_id":"flow-1","domain":"video.example","remote_ip":"203.0.113.10","remote_asn":64496,"remote_port":443,"protocol":"tls","favicon_sha256":"a1b2c3","dpi_evidence":{"source":"nDPI","signals":["sni=video.example"],"attributes":{"ja4":"t13d"}},"device_evidence":[{"field":"hostname","text":"device.local","sequence":null}]}]}}"#
        );

        assert_control_message_golden();
    }

    fn assert_control_message_golden() {
        let messages = [
            serde_json::to_string(&ClientRequest::Health {
                request_id: "h".into(),
            })
            .unwrap(),
            serde_json::to_string(&ClientRequest::Version {
                request_id: "v".into(),
            })
            .unwrap(),
            serde_json::to_string(&ClientRequest::RuleVersion {
                request_id: "r".into(),
            })
            .unwrap(),
            serde_json::to_string(&ClientRequest::Metadata {
                request_id: "m".into(),
                kind: EntityKind::Application,
                id: "app".into(),
            })
            .unwrap(),
            serde_json::to_string(&ServerResponse::Health {
                request_id: "h".into(),
                health: ClassifierHealth {
                    ready: true,
                    detail: None,
                },
            })
            .unwrap(),
            serde_json::to_string(&ServerResponse::Version {
                request_id: "v".into(),
                version: ClassifierVersion {
                    version: "1.2.3".into(),
                    build: None,
                },
                rule_context: None,
            })
            .unwrap(),
            serde_json::to_string(&ServerResponse::RuleVersion {
                request_id: "r".into(),
                version: RuleVersion {
                    version: "2026.1".into(),
                    revision: None,
                },
            })
            .unwrap(),
            serde_json::to_string(&ServerResponse::Metadata {
                request_id: "m".into(),
                metadata: None,
            })
            .unwrap(),
            serde_json::to_string(&ServerResponse::Error {
                request_id: "e".into(),
                code: "invalid_request".into(),
                message: "bad request".into(),
            })
            .unwrap(),
        ];
        assert_eq!(messages[0], r#"{"type":"health","request_id":"h"}"#);
        assert_eq!(messages[1], r#"{"type":"version","request_id":"v"}"#);
        assert_eq!(messages[2], r#"{"type":"rule_version","request_id":"r"}"#);
        assert_eq!(
            messages[3],
            r#"{"type":"metadata","request_id":"m","kind":"application","id":"app"}"#
        );
        assert_eq!(
            messages[4],
            r#"{"type":"health","request_id":"h","health":{"ready":true,"detail":null}}"#
        );
        assert_eq!(
            messages[5],
            r#"{"type":"version","request_id":"v","version":{"version":"1.2.3","build":null}}"#
        );
        assert_eq!(
            messages[6],
            r#"{"type":"rule_version","request_id":"r","version":{"version":"2026.1","revision":null}}"#
        );
        assert_eq!(
            messages[7],
            r#"{"type":"metadata","request_id":"m","metadata":null}"#
        );
        assert_eq!(
            messages[8],
            r#"{"type":"error","request_id":"e","code":"invalid_request","message":"bad request"}"#
        );
    }

    #[test]
    fn handshake_negotiates_frame_limit() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            let handshake = Handshake {
                min_protocol_version: PROTOCOL_VERSION,
                max_protocol_version: PROTOCOL_VERSION,
                capabilities: vec!["classify_batch_v2".into()],
                max_frame_bytes: MAX_FRAME_BYTES,
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake,
                    accepted: true,
                    error: None
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&response_for(request)).unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(
            client
                .classify_batch(ClassificationBatchRequest {
                    entries: vec![],
                    expected_rule_context: None
                })
                .is_ok()
        );
        assert_eq!(client.negotiated_protocol_version(), PROTOCOL_VERSION);
        assert_eq!(client.negotiated_max_frame_bytes(), MAX_FRAME_BYTES);
        server.join().unwrap();
    }

    #[test]
    fn handshake_rejected_returns_protocol_error() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            let handshake = Handshake {
                min_protocol_version: PROTOCOL_VERSION,
                max_protocol_version: PROTOCOL_VERSION,
                capabilities: vec![],
                max_frame_bytes: MAX_FRAME_BYTES,
            };
            writeln!(
                stream,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake,
                    accepted: false,
                    error: Some("unsupported".into())
                })
                .unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(matches!(
            client.classify_batch(ClassificationBatchRequest {
                entries: vec![],
                expected_rule_context: None
            }),
            Err(ClassifierClientError::Protocol { .. })
        ));
        server.join().unwrap();
    }

    #[test]
    fn handshake_invalid_request_falls_back_to_v1() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Error {
                    request_id,
                    code: "invalid_request".into(),
                    message: "unknown request".into()
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&response_for(request)).unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(
            client
                .classify_batch(ClassificationBatchRequest {
                    entries: vec![],
                    expected_rule_context: None
                })
                .is_ok()
        );
        assert!(client.v1_fallback());
        server.join().unwrap();
    }

    #[test]
    fn client_reuses_connection_and_handles_all_supported_calls() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            for _ in 0..6 {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                let response = response_for(request);
                writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
            }
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();

        assert_eq!(
            client
                .classify_batch(ClassificationBatchRequest {
                    entries: vec![],
                    expected_rule_context: None
                })
                .unwrap()
                .entries,
            vec![]
        );
        assert!(client.health().unwrap().ready);
        assert_eq!(client.classifier_version().unwrap().version, "1.2.3");
        assert_eq!(client.rule_version().unwrap().version, "2026.1");
        assert_eq!(
            client
                .metadata(EntityKind::Application, "app")
                .unwrap()
                .unwrap()
                .name,
            "Example App"
        );
        server.join().unwrap();
    }

    #[test]
    fn next_call_reconnects_after_connection_failure() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let client = ClassifierClient::new(test_config(socket_path.clone())).unwrap();
        assert!(matches!(
            client.health(),
            Err(ClassifierClientError::Connect { .. })
        ));

        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            for index in 0..2 {
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                writeln!(
                    stream,
                    "{}",
                    serde_json::to_string(&response_for(request)).unwrap()
                )
                .unwrap();
                if index == 1 {
                    break;
                }
                line.clear();
                BufReader::new(stream.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
            }
        });
        assert!(client.health().unwrap().ready);
        server.join().unwrap();
    }

    fn test_config(socket_path: PathBuf) -> ClassifierClientConfig {
        ClassifierClientConfig {
            socket_path,
            connect_timeout: Duration::from_millis(250),
            read_timeout: Duration::from_secs(1),
            write_timeout: Duration::from_secs(1),
            max_line_bytes: 4096,
        }
    }

    fn response_for(request: ClientRequest) -> ServerResponse {
        match request {
            ClientRequest::ClassifyBatch { request_id, .. } => {
                ServerResponse::ClassificationBatch {
                    request_id,
                    result: ClassificationBatchResult {
                        entries: vec![],
                        rule_context: None,
                    },
                }
            }
            ClientRequest::MatchFlowSamples { request_id, .. } => ServerResponse::FlowSampleMatch {
                request_id,
                result: FlowSampleMatchResult::default(),
            },
            ClientRequest::Handshake { request_id, .. } => ServerResponse::Handshake {
                request_id,
                handshake: Handshake {
                    min_protocol_version: PROTOCOL_VERSION,
                    max_protocol_version: PROTOCOL_VERSION,
                    capabilities: vec!["classify_batch_v2".into()],
                    max_frame_bytes: MAX_FRAME_BYTES,
                },
                accepted: true,
                error: None,
            },
            ClientRequest::MatchFlowSamplesBatch { .. } | ClientRequest::MetadataBatch { .. } => {
                panic!("unexpected v2 request in legacy mock")
            }
            ClientRequest::EvaluateQualityCongestion {
                request_id,
                streams,
                ..
            } => ServerResponse::QualityCongestion {
                request_id,
                results: streams
                    .iter()
                    .map(|stream| QualityResult {
                        checkpoint: stream
                            .checkpoint
                            .clone()
                            .unwrap_or_else(|| format!("mock-checkpoint:{}", stream.path_id)),
                        events: Vec::new(),
                        removed_event_ids: Vec::new(),
                    })
                    .collect(),
            },
            ClientRequest::Health { request_id } => ServerResponse::Health {
                request_id,
                health: ClassifierHealth {
                    ready: true,
                    detail: None,
                },
            },
            ClientRequest::Version { request_id } => ServerResponse::Version {
                request_id,
                version: ClassifierVersion {
                    version: "1.2.3".into(),
                    build: None,
                },
                rule_context: None,
            },
            ClientRequest::RuleVersion { request_id } => ServerResponse::RuleVersion {
                request_id,
                version: RuleVersion {
                    version: "2026.1".into(),
                    revision: None,
                },
            },
            ClientRequest::Metadata { request_id, .. } => ServerResponse::Metadata {
                request_id,
                metadata: Some(EntityMetadata {
                    id: "app".into(),
                    name: "Example App".into(),
                    icon_domain: None,
                    fallback_domains: vec![],
                    local_fallback: None,
                    organization_id: None,
                }),
            },
            ClientRequest::ApplyEntitlement {
                request_id,
                entitlement,
            } => ServerResponse::EntitlementApplied {
                request_id,
                entitlement: ClassifierEntitlement {
                    edition: entitlement.edition,
                    license_status: entitlement.license_status,
                    lease_valid_until: Some(entitlement.lease_valid_until),
                    rule_version: entitlement.allowed_rule.map(|rule| rule.rule_version),
                },
            },
            ClientRequest::Identity { request_id } => ServerResponse::Identity {
                request_id,
                identity: ClassifierIdentity {
                    key_id: "test-key-id".into(),
                    public_key: "00".repeat(32),
                },
            },
            ClientRequest::EntitlementStatus { request_id } => ServerResponse::EntitlementStatus {
                request_id,
                entitlement: ClassifierEntitlement {
                    edition: "community".into(),
                    license_status: "unlicensed".into(),
                    lease_valid_until: None,
                    rule_version: Some("2026.1".into()),
                },
            },
            ClientRequest::RuleStats { request_id } => ServerResponse::RuleStats {
                request_id,
                stats: RuleStats::default(),
            },
            ClientRequest::ReloadRules { request_id } => ServerResponse::ReloadRules {
                request_id,
                stats: RuleStats::default(),
            },
        }
    }

    #[test]
    fn flow_sample_match_wire_contract_is_stable() {
        let request = ClientRequest::MatchFlowSamples {
            request_id: "sample-42".into(),
            request: FlowSampleMatchRequest {
                flow: FlowSampleKey {
                    client_ip: "192.168.1.10".into(),
                    client_port: 51_000,
                    remote_ip: "203.0.113.20".into(),
                    remote_port: 443,
                    protocol: "tcp".into(),
                    first_seen_unix_ms: 1_800_000_000_000,
                },
                packets: vec![SamplePacketInput {
                    direction: SamplePacketDirection::Upload,
                    captured_length: 4,
                    payload: vec![0x33, 0x66, 0x00, 0x0b],
                    payload_b64: None,
                }],
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"type":"match_flow_samples","request_id":"sample-42","request":{"flow":{"client_ip":"192.168.1.10","client_port":51000,"remote_ip":"203.0.113.20","remote_port":443,"protocol":"tcp","first_seen_unix_ms":1800000000000},"packets":[{"direction":"upload","captured_length":4,"payload":[51,102,0,11]}]}}"#
        );
        let decoded: ClientRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, request);

        let response = ServerResponse::FlowSampleMatch {
            request_id: "sample-42".into(),
            result: FlowSampleMatchResult {
                matches: vec![FlowSampleApplicationMatch {
                    application_id: "honor_of_kings".into(),
                    confidence: 0.95,
                    signature_hits: 1,
                }],
            },
        };
        let response_json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            response_json,
            r#"{"type":"flow_sample_match","request_id":"sample-42","result":{"matches":[{"application_id":"honor_of_kings","confidence":0.95}]}}"#
        );
        let decoded: ServerResponse = serde_json::from_str(&response_json).unwrap();
        assert_eq!(decoded, response);
    }

    #[test]
    fn signature_evidence_round_trips_in_classification_request() {
        let request = ClientRequest::ClassifyBatch {
            request_id: "request-43".into(),
            request: ClassificationBatchRequest {
                entries: vec![ClassificationRequest {
                    entry_id: "flow-1".into(),
                    domain_only: false,
                    domain: None,
                    remote_ip: None,
                    remote_asn: None,
                    remote_port: None,
                    protocol: None,
                    favicon_sha256: None,
                    dpi_evidence: None,
                    device_evidence: Vec::new(),
                    signature_evidence: vec![ApplicationSignatureEvidence {
                        application_id: "honor_of_kings".into(),
                        source: "payload_signature".into(),
                        confidence: 0.95,
                        signature_hits: 1,
                    }],
                }],
                expected_rule_context: None,
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("\"signature_evidence\""));
        assert!(json.contains("\"payload_signature\""));
        let decoded: ClientRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, request);

        let empty = serde_json::to_string(&ClientRequest::ClassifyBatch {
            request_id: "request-44".into(),
            request: ClassificationBatchRequest {
                entries: vec![ClassificationRequest {
                    entry_id: "flow-2".into(),
                    domain_only: false,
                    domain: None,
                    remote_ip: None,
                    remote_asn: None,
                    remote_port: None,
                    protocol: None,
                    favicon_sha256: None,
                    dpi_evidence: None,
                    device_evidence: Vec::new(),
                    signature_evidence: Vec::new(),
                }],
                expected_rule_context: None,
            },
        })
        .unwrap();
        assert!(
            !empty.contains("signature_evidence"),
            "absent evidence must stay out of the wire shape"
        );
    }

    #[test]
    fn signature_hit_counts_round_trip_and_default_to_one() {
        let evidence = ApplicationSignatureEvidence {
            application_id: "honor_of_kings".into(),
            source: "payload_signature".into(),
            confidence: 0.95,
            signature_hits: 3,
        };
        let json = serde_json::to_string(&evidence).unwrap();
        assert!(json.contains("\"signature_hits\":3"));
        assert_eq!(
            serde_json::from_str::<ApplicationSignatureEvidence>(&json).unwrap(),
            evidence
        );

        let legacy: ApplicationSignatureEvidence = serde_json::from_str(
            r#"{"application_id":"honor_of_kings","source":"payload_signature","confidence":0.95}"#,
        )
        .unwrap();
        assert_eq!(legacy.signature_hits, 1);

        let one = ApplicationSignatureEvidence {
            signature_hits: 1,
            ..evidence
        };
        assert!(
            !serde_json::to_string(&one)
                .unwrap()
                .contains("signature_hits"),
            "a default hit count must stay out of the legacy wire shape"
        );

        let result = FlowSampleMatchResult {
            matches: vec![FlowSampleApplicationMatch {
                application_id: "honor_of_kings".into(),
                confidence: 0.95,
                signature_hits: 3,
            }],
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"signature_hits\":3"));
        let legacy: FlowSampleMatchResult = serde_json::from_str(
            r#"{"matches":[{"application_id":"honor_of_kings","confidence":0.95}]}"#,
        )
        .unwrap();
        assert_eq!(legacy.matches[0].signature_hits, 1);
    }

    #[test]
    fn entitlement_wire_contract_is_stable() {
        let request = ClientRequest::ApplyEntitlement {
            request_id: "lease-1".into(),
            entitlement: EntitlementLease {
                signed_entitlement: None,
                edition: "pro".into(),
                license_status: "active".into(),
                lease_valid_until: 1_800_000_000,
                allowed_rule: Some(AllowedRule {
                    artifact_id: "artifact-1".into(),
                    rule_version: "2026.09".into(),
                    edition: "pro".into(),
                }),
                cloud_api_url: "https://cloud.example".into(),
                installation_credential: Some("secret".into()),
                sealed_rule_key: None,
            },
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            "{\"type\":\"apply_entitlement\",\"request_id\":\"lease-1\",\"entitlement\":{\"edition\":\"pro\",\"license_status\":\"active\",\"lease_valid_until\":1800000000,\"allowed_rule\":{\"artifact_id\":\"artifact-1\",\"rule_version\":\"2026.09\",\"edition\":\"pro\"},\"cloud_api_url\":\"https://cloud.example\",\"installation_credential\":\"secret\"}}"
        );
    }

    #[test]
    fn rule_stats_wire_contract_is_stable() {
        let stats = RuleStats {
            application_count: 120,
            selfhost_application_count: 8,
            client_count: 45,
            protocol_count: 200,
            rule_version: "2026.09".into(),
            updated_at_unix_ms: 1_800_000_012_345,
            sample_match_requests: 7,
            signature_match_count: 3,
            signature_match_application_count: 4,
        };
        let json = serde_json::to_string(&ServerResponse::ReloadRules {
            request_id: "reload-1".into(),
            stats: stats.clone(),
        })
        .unwrap();
        assert_eq!(
            json,
            "{\"type\":\"reload_rules\",\"request_id\":\"reload-1\",\"stats\":{\"application_count\":120,\"selfhost_application_count\":8,\"client_count\":45,\"protocol_count\":200,\"rule_version\":\"2026.09\",\"updated_at_unix_ms\":1800000012345,\"sample_match_requests\":7,\"signature_match_count\":3,\"signature_match_application_count\":4}}"
        );
        let decoded: ServerResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(
            decoded,
            ServerResponse::ReloadRules {
                request_id: "reload-1".into(),
                stats,
            }
        );

        let request_json = serde_json::to_string(&ClientRequest::RuleStats {
            request_id: "stats-1".into(),
        })
        .unwrap();
        assert_eq!(
            request_json,
            "{\"type\":\"rule_stats\",\"request_id\":\"stats-1\"}"
        );
        let decoded: ClientRequest = serde_json::from_str(&request_json).unwrap();
        assert_eq!(
            decoded,
            ClientRequest::RuleStats {
                request_id: "stats-1".into(),
            }
        );
    }

    #[test]
    fn supports_payload_b64_resets_on_disconnect_and_v1_fallback() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            // Connection 1: v2 with payload_b64_v1, handles one health call, then drops.
            {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let ClientRequest::Handshake { request_id, .. } =
                    serde_json::from_str(line.trim_end()).unwrap()
                else {
                    panic!("expected v2 handshake");
                };
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&ServerResponse::Handshake {
                        request_id,
                        handshake: Handshake {
                            min_protocol_version: 1,
                            max_protocol_version: 2,
                            capabilities: vec!["payload_b64_v1".into()],
                            max_frame_bytes: MAX_FRAME_BYTES,
                        },
                        accepted: true,
                        error: None,
                    })
                    .unwrap()
                )
                .unwrap();
                line.clear();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&response_for(request)).unwrap()
                )
                .unwrap();
                // Drop connection so next call sees EOF and invalidates connection.
            }
            // Connection 2: legacy v1 daemon rejecting handshake with invalid_request.
            {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut writer = stream;
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let ClientRequest::Handshake { request_id, .. } =
                    serde_json::from_str(line.trim_end()).unwrap()
                else {
                    panic!("expected handshake on reconnect");
                };
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&ServerResponse::Error {
                        request_id,
                        code: "invalid_request".into(),
                        message: "legacy v1".into(),
                    })
                    .unwrap()
                )
                .unwrap();
                line.clear();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&response_for(request)).unwrap()
                )
                .unwrap();
            }
        });

        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(!client.supports_payload_b64());
        client.health().unwrap();
        assert!(client.supports_payload_b64());

        // Connection 1 dropped -> error invalidates connection and clears capability flag.
        assert!(client.health().is_err());
        assert!(!client.supports_payload_b64());

        // Reconnects to legacy v1 daemon -> capability stays false.
        client.health().unwrap();
        assert!(client.v1_fallback());
        assert!(!client.supports_payload_b64());
        server.join().unwrap();
    }

    fn quality_stream(checkpoint: Option<&str>) -> QualityStream {
        QualityStream {
            gateway_id: "gateway-1".into(),
            path_id: "wan".into(),
            family: "ipv4".into(),
            direction: "upload".into(),
            checkpoint: checkpoint.map(str::to_owned),
            windows: Vec::new(),
        }
    }

    #[test]
    fn capability_negotiation_tracks_quality_and_payload_support() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake {
                request_id,
                handshake,
            } = serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            assert_eq!(handshake.min_protocol_version, PROTOCOL_VERSION);
            assert_eq!(handshake.max_protocol_version, PROTOCOL_VERSION);
            assert_eq!(handshake.max_frame_bytes, MAX_FRAME_BYTES);
            for expected in [
                "classify_batch_v2",
                "match_flow_samples_batch_v1",
                "payload_b64_v1",
                "rule_context_v1",
            ] {
                assert!(
                    handshake.capabilities.iter().any(|cap| cap == expected),
                    "missing requested capability {expected}"
                );
            }
            assert!(
                !handshake
                    .capabilities
                    .iter()
                    .any(|cap| cap == "quality_pro_v1"),
                "quality_pro_v1 must be an unsolicited daemon offer"
            );
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake: Handshake {
                        min_protocol_version: PROTOCOL_VERSION,
                        max_protocol_version: PROTOCOL_VERSION,
                        capabilities: vec![
                            "classify_batch_v2".into(),
                            "payload_b64_v1".into(),
                            "quality_pro_v1".into(),
                        ],
                        max_frame_bytes: 2048,
                    },
                    accepted: true,
                    error: None,
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
            assert!(matches!(request, ClientRequest::Health { .. }));
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&response_for(request)).unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(!client.supports_payload_b64());
        assert!(!client.supports_quality_pro());
        client.health().unwrap();
        assert!(client.supports_payload_b64());
        assert!(client.supports_quality_pro());
        assert!(!client.v1_fallback());
        assert_eq!(client.negotiated_protocol_version(), PROTOCOL_VERSION);
        assert_eq!(client.negotiated_max_frame_bytes(), 2048);
        server.join().unwrap();
    }

    #[test]
    fn echoed_requested_capabilities_do_not_grant_quality_pro() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake {
                request_id,
                handshake,
            } = serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake: Handshake {
                        min_protocol_version: PROTOCOL_VERSION,
                        max_protocol_version: PROTOCOL_VERSION,
                        capabilities: handshake.capabilities,
                        max_frame_bytes: MAX_FRAME_BYTES,
                    },
                    accepted: true,
                    error: None,
                })
                .unwrap()
            )
            .unwrap();
            for _ in 0..2 {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                assert!(
                    matches!(request, ClientRequest::Health { .. }),
                    "quality request must short-circuit before the wire"
                );
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&response_for(request)).unwrap()
                )
                .unwrap();
            }
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        client.health().unwrap();
        assert!(client.supports_payload_b64());
        assert!(!client.supports_quality_pro());
        let error = client
            .evaluate_quality_congestion("installation-1".into(), vec![quality_stream(None)])
            .unwrap_err();
        assert!(matches!(
            error,
            ClassifierClientError::Server { ref code, .. } if code == "classifier_upgrade_required"
        ));
        assert!(client.health().unwrap().ready);
        assert!(!client.supports_quality_pro());
        server.join().unwrap();
    }

    #[test]
    fn legacy_daemon_falls_back_to_v1_and_refuses_quality_ipc() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Error {
                    request_id,
                    code: "invalid_request".into(),
                    message: "unknown request type handshake".into(),
                })
                .unwrap()
            )
            .unwrap();
            for expected in ["classify", "health"] {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                match (expected, &request) {
                    ("classify", ClientRequest::ClassifyBatch { .. })
                    | ("health", ClientRequest::Health { .. }) => {}
                    _ => panic!("unexpected legacy daemon request during {expected}"),
                }
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&response_for(request)).unwrap()
                )
                .unwrap();
            }
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(
            client
                .classify_batch(ClassificationBatchRequest {
                    entries: vec![],
                    expected_rule_context: None,
                })
                .is_ok()
        );
        assert!(client.v1_fallback());
        assert_eq!(client.negotiated_protocol_version(), 1);
        assert_eq!(client.negotiated_max_frame_bytes(), LEGACY_FRAME_BYTES);
        assert!(!client.supports_payload_b64());
        assert!(!client.supports_quality_pro());
        let error = client
            .evaluate_quality_congestion("installation-1".into(), vec![quality_stream(None)])
            .unwrap_err();
        assert!(matches!(
            error,
            ClassifierClientError::Server { ref code, .. } if code == "classifier_upgrade_required"
        ));
        assert!(client.health().unwrap().ready);
        assert!(client.v1_fallback());
        server.join().unwrap();
    }

    #[test]
    fn handshake_unsupported_protocol_version_maps_to_protocol_error() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                stream,
                "{}",
                serde_json::to_string(&ServerResponse::Error {
                    request_id,
                    code: "unsupported_protocol_version".into(),
                    message: "only protocol 2 is supported".into(),
                })
                .unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        let error = client.health().unwrap_err();
        assert!(matches!(
            error,
            ClassifierClientError::Protocol { ref message }
                if message.contains("unsupported protocol version: only protocol 2 is supported")
        ));
        server.join().unwrap();
    }

    #[test]
    fn quality_congestion_ipc_round_trips_checkpoints_and_events() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake: Handshake {
                        min_protocol_version: PROTOCOL_VERSION,
                        max_protocol_version: PROTOCOL_VERSION,
                        capabilities: vec!["classify_batch_v2".into(), "quality_pro_v1".into(),],
                        max_frame_bytes: MAX_FRAME_BYTES,
                    },
                    accepted: true,
                    error: None,
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::EvaluateQualityCongestion {
                request_id,
                installation_id,
                streams,
            } = serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected quality evaluation request");
            };
            assert_eq!(installation_id, "installation-1");
            assert_eq!(streams.len(), 2);
            assert_eq!(streams[0].checkpoint.as_deref(), Some("opaque-0"));
            assert_eq!(streams[1].direction, "download");
            assert_eq!(streams[1].family, "ipv6");
            let response = ServerResponse::QualityCongestion {
                request_id,
                results: vec![
                    QualityResult {
                        checkpoint: "opaque-1".into(),
                        events: vec![QualityEvent {
                            event_id: "event-1".into(),
                            kind: "congestion".into(),
                            status: "open".into(),
                            started_at: 1_800_000_000,
                            updated_at: 1_800_000_010,
                            confidence: 80,
                            evidence: vec!["utilization=900".into()],
                        }],
                        removed_event_ids: vec!["event-0".into()],
                    },
                    QualityResult {
                        checkpoint: "opaque-2".into(),
                        events: Vec::new(),
                        removed_event_ids: Vec::new(),
                    },
                ],
            };
            writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
        });
        let streams = vec![
            quality_stream(Some("opaque-0")),
            QualityStream {
                family: "ipv6".into(),
                direction: "download".into(),
                ..quality_stream(None)
            },
        ];
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        let results = client
            .evaluate_quality_congestion("installation-1".into(), streams)
            .unwrap();
        assert!(client.supports_quality_pro());
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].checkpoint, "opaque-1");
        assert_eq!(results[0].events.len(), 1);
        assert_eq!(results[0].events[0].event_id, "event-1");
        assert_eq!(results[0].events[0].status, "open");
        assert_eq!(results[0].removed_event_ids, vec!["event-0"]);
        assert_eq!(results[1].checkpoint, "opaque-2");
        server.join().unwrap();
    }

    #[test]
    fn quality_congestion_rejects_result_count_mismatch() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake: Handshake {
                        min_protocol_version: PROTOCOL_VERSION,
                        max_protocol_version: PROTOCOL_VERSION,
                        capabilities: vec!["quality_pro_v1".into()],
                        max_frame_bytes: MAX_FRAME_BYTES,
                    },
                    accepted: true,
                    error: None,
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::EvaluateQualityCongestion { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected first quality evaluation request");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::QualityCongestion {
                    request_id,
                    results: Vec::new(),
                })
                .unwrap()
            )
            .unwrap();
            line.clear();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::EvaluateQualityCongestion { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected second quality evaluation request");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::QualityCongestion {
                    request_id,
                    results: vec![QualityResult {
                        checkpoint: "opaque-unchanged".into(),
                        events: Vec::new(),
                        removed_event_ids: Vec::new(),
                    }],
                })
                .unwrap()
            )
            .unwrap();
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        let error = client
            .evaluate_quality_congestion("installation-1".into(), vec![quality_stream(None)])
            .unwrap_err();
        assert!(matches!(
            error,
            ClassifierClientError::Protocol { ref message }
                if message == "quality result count mismatch"
        ));
        let results = client
            .evaluate_quality_congestion("installation-1".into(), vec![quality_stream(None)])
            .unwrap();
        assert_eq!(results[0].checkpoint, "opaque-unchanged");
        server.join().unwrap();
    }

    #[test]
    fn quality_window_target_rtts_old_json_omission_and_round_trip() {
        let old_json = r#"{"bucket_start":1800000000,"utilization_permille":550,"rtt_ms":24,"target_count":2,"elevated_targets":1,"qdisc_drops":3,"retransmits":4,"gap":true,"route_changed":false}"#;
        let decoded: QualityWindow = serde_json::from_str(old_json).unwrap();
        assert!(decoded.target_rtts.is_empty());
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::from_str::<serde_json::Value>(&old_json).unwrap()
        );
        assert!(
            !serde_json::to_string(&decoded)
                .unwrap()
                .contains("target_rtts")
        );

        let with_targets = QualityWindow {
            target_rtts: vec![(0x0102_0304_0506_0708, 17), (42, 240)],
            ..decoded
        };
        let json = serde_json::to_string(&with_targets).unwrap();
        assert!(json.contains(r#""target_rtts":[[72623859790382856,17],[42,240]]"#));
        let round_trip: QualityWindow = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, with_targets);
    }

    #[test]
    fn quality_congestion_wire_contract_is_stable() {
        let request = ClientRequest::EvaluateQualityCongestion {
            request_id: "quality-1".into(),
            installation_id: "install-1".into(),
            streams: vec![QualityStream {
                gateway_id: "gateway-1".into(),
                path_id: "wan".into(),
                family: "ipv4".into(),
                direction: "upload".into(),
                checkpoint: Some("opaque-0".into()),
                windows: vec![QualityWindow {
                    bucket_start: 1_800_000_000,
                    utilization_permille: Some(550),
                    rtt_ms: Some(24),
                    target_count: 2,
                    elevated_targets: 1,
                    target_rtts: vec![],
                    qdisc_drops: 3,
                    retransmits: 4,
                    gap: true,
                    route_changed: false,
                }],
            }],
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"type":"evaluate_quality_congestion","request_id":"quality-1","installation_id":"install-1","streams":[{"gateway_id":"gateway-1","path_id":"wan","family":"ipv4","direction":"upload","checkpoint":"opaque-0","windows":[{"bucket_start":1800000000,"utilization_permille":550,"rtt_ms":24,"target_count":2,"elevated_targets":1,"qdisc_drops":3,"retransmits":4,"gap":true,"route_changed":false}]}]}"#
        );
        assert_eq!(
            serde_json::from_str::<ClientRequest>(&json).unwrap(),
            request
        );

        let response = ServerResponse::QualityCongestion {
            request_id: "quality-1".into(),
            results: vec![QualityResult {
                checkpoint: "opaque-1".into(),
                events: vec![QualityEvent {
                    event_id: "event-1".into(),
                    kind: "congestion".into(),
                    status: "open".into(),
                    started_at: 1_800_000_000,
                    updated_at: 1_800_000_010,
                    confidence: 80,
                    evidence: vec!["utilization=900".into()],
                }],
                removed_event_ids: vec!["event-0".into()],
            }],
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            json,
            r#"{"type":"quality_congestion","request_id":"quality-1","results":[{"checkpoint":"opaque-1","events":[{"event_id":"event-1","kind":"congestion","status":"open","started_at":1800000000,"updated_at":1800000010,"confidence":80,"evidence":["utilization=900"]}],"removed_event_ids":["event-0"]}]}"#
        );
        assert_eq!(
            serde_json::from_str::<ServerResponse>(&json).unwrap(),
            response
        );
    }

    #[test]
    fn flow_sample_match_batch_signature_fields_round_trip() {
        let response = ServerResponse::MatchFlowSamplesBatch {
            request_id: "batch-1".into(),
            result: FlowSampleMatchBatchResult {
                entries: vec![FlowSampleMatchResult {
                    matches: vec![FlowSampleApplicationMatch {
                        application_id: "honor_of_kings".into(),
                        confidence: 0.95,
                        signature_hits: 2,
                    }],
                }],
                errors: Vec::new(),
                rule_context: None,
            },
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains(r#""type":"match_flow_samples_batch""#));
        assert!(json.contains(r#""signature_hits":2"#));
        assert!(!json.contains(r#""errors""#));
        assert!(!json.contains(r#""rule_context""#));
        assert_eq!(
            serde_json::from_str::<ServerResponse>(&json).unwrap(),
            response
        );

        let legacy: ServerResponse = serde_json::from_str(
            r#"{"type":"match_flow_samples_batch","request_id":"batch-2","result":{"entries":[{"matches":[{"application_id":"qq_speed","confidence":0.9}]}]}}"#,
        )
        .unwrap();
        let ServerResponse::MatchFlowSamplesBatch { result, .. } = legacy else {
            panic!("expected batch response");
        };
        assert_eq!(result.entries[0].matches[0].signature_hits, 1);
        assert!(result.errors.is_empty());
        assert!(result.rule_context.is_none());

        let request = ClientRequest::ClassifyBatch {
            request_id: "request-signature".into(),
            request: ClassificationBatchRequest {
                entries: vec![ClassificationRequest {
                    entry_id: "flow-1".into(),
                    domain_only: false,
                    domain: None,
                    remote_ip: None,
                    remote_asn: None,
                    remote_port: Some(443),
                    protocol: Some("tcp".into()),
                    favicon_sha256: None,
                    dpi_evidence: None,
                    device_evidence: Vec::new(),
                    signature_evidence: vec![ApplicationSignatureEvidence {
                        application_id: "honor_of_kings".into(),
                        source: "payload_signature".into(),
                        confidence: 0.95,
                        signature_hits: 2,
                    }],
                }],
                expected_rule_context: None,
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains(r#""signature_evidence""#));
        assert!(json.contains(r#""signature_hits":2"#));
        assert_eq!(
            serde_json::from_str::<ClientRequest>(&json).unwrap(),
            request
        );
    }

    #[test]
    fn diagnostic_ipc_maps_health_version_stats_and_errors() {
        let tempdir = tempfile::tempdir().unwrap();
        let socket_path = tempdir.path().join("classifier.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let ClientRequest::Handshake { request_id, .. } =
                serde_json::from_str(line.trim_end()).unwrap()
            else {
                panic!("expected handshake");
            };
            writeln!(
                writer,
                "{}",
                serde_json::to_string(&ServerResponse::Handshake {
                    request_id,
                    handshake: Handshake {
                        min_protocol_version: PROTOCOL_VERSION,
                        max_protocol_version: PROTOCOL_VERSION,
                        capabilities: vec!["classify_batch_v2".into()],
                        max_frame_bytes: MAX_FRAME_BYTES,
                    },
                    accepted: true,
                    error: None,
                })
                .unwrap()
            )
            .unwrap();
            let mut health_calls = 0;
            let mut reload_calls = 0;
            for _ in 0..6 {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let request: ClientRequest = serde_json::from_str(line.trim_end()).unwrap();
                let response = match request {
                    ClientRequest::Health { request_id } => {
                        health_calls += 1;
                        ServerResponse::Health {
                            request_id,
                            health: ClassifierHealth {
                                ready: health_calls > 1,
                                detail: (health_calls == 1).then(|| "loading rules".to_owned()),
                            },
                        }
                    }
                    ClientRequest::Version { request_id } => ServerResponse::Version {
                        request_id,
                        version: ClassifierVersion {
                            version: "1.2.3".into(),
                            build: Some("build-1".into()),
                        },
                        rule_context: Some(RuleContext {
                            instance_id: "instance-1".into(),
                            rule_generation: 7,
                            entitlement_epoch: 3,
                            rule_version: "2026.09".into(),
                            rule_revision: "rev-1".into(),
                            edition: "pro".into(),
                        }),
                    },
                    ClientRequest::RuleStats { request_id } => ServerResponse::RuleStats {
                        request_id,
                        stats: RuleStats {
                            application_count: 5,
                            selfhost_application_count: 1,
                            client_count: 2,
                            protocol_count: 3,
                            rule_version: "2026.09".into(),
                            updated_at_unix_ms: 1_800_000_000_000,
                            sample_match_requests: 7,
                            signature_match_count: 3,
                            signature_match_application_count: 4,
                        },
                    },
                    ClientRequest::ReloadRules { request_id } => {
                        reload_calls += 1;
                        if reload_calls == 1 {
                            ServerResponse::Error {
                                request_id,
                                code: "not_ready".into(),
                                message: "reloading rules".into(),
                            }
                        } else {
                            ServerResponse::Error {
                                request_id,
                                code: "rule_reload_failed".into(),
                                message: "invalid rules".into(),
                            }
                        }
                    }
                    _ => panic!("unexpected diagnostic IPC request"),
                };
                writeln!(writer, "{}", serde_json::to_string(&response).unwrap()).unwrap();
            }
        });
        let client = ClassifierClient::new(test_config(socket_path)).unwrap();
        assert!(matches!(
            client.health(),
            Err(ClassifierClientError::NotReady { ref detail })
                if detail == ": loading rules"
        ));
        let (version, context) = client.classifier_version_with_rule_context().unwrap();
        assert_eq!(version.version, "1.2.3");
        assert_eq!(version.build.as_deref(), Some("build-1"));
        assert_eq!(
            context,
            Some(RuleContext {
                instance_id: "instance-1".into(),
                rule_generation: 7,
                entitlement_epoch: 3,
                rule_version: "2026.09".into(),
                rule_revision: "rev-1".into(),
                edition: "pro".into(),
            })
        );
        let stats = client.rule_stats().unwrap();
        assert_eq!(stats.application_count, 5);
        assert_eq!(stats.sample_match_requests, 7);
        assert_eq!(stats.signature_match_count, 3);
        assert_eq!(stats.signature_match_application_count, 4);
        assert!(matches!(
            client.reload_rules(),
            Err(ClassifierClientError::NotReady { ref detail })
                if detail == ": reloading rules"
        ));
        assert!(matches!(
            client.reload_rules(),
            Err(ClassifierClientError::Server { ref code, ref message })
                if code == "rule_reload_failed" && message == "invalid rules"
        ));
        assert!(client.health().unwrap().ready);
        server.join().unwrap();
    }
}
