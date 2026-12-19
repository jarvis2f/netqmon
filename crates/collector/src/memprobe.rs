//! Memory-probe helpers for `netqmon-memsim`.
//!
//! This module is compiled only with the `memory-sim` feature. It drives the
//! real Collector cache implementations and the real classifier IPC client
//! against a lightweight local mock daemon so the simulator can exercise the
//! same bounded caches and wire paths without opening an HTTP listener.

use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use netqmon_classifier_client::{
    ClassificationBatchResult, ClassificationResult as WireResult, ClassifiedEntity,
    ClassifierVersion, ClientRequest, DeviceEvidenceResult, RuleContext, ServerResponse,
};
use netqmon_protocol::v1::TelemetryBatch;
use serde::Serialize;
use subtle::ConstantTimeEq;

use crate::classification_cache::{ClassificationCache, ClassificationKey};
use crate::classifier::{
    ClassificationEvidence, ClassificationInput, ClassificationResult, ClassifierHandle,
    EntityClassification, ProtocolClassification,
};
use crate::device_identification::DestinationEvidenceCache;
use crate::dpi::DpiCacheProbe;
use crate::endpoint_caches::DnsDomainCache;
use crate::policy::FlowContextCache;

#[derive(Clone, Debug, Default, Serialize)]
pub struct CollectorCacheSnapshot {
    pub flow_context_explicit_entries: usize,
    pub flow_context_anonymous_entries: usize,
    pub flow_context_identity_entries: usize,
    pub flow_context_ambiguities: usize,
    pub flow_context_estimated_bytes: u64,
    pub dns_entries: usize,
    pub dns_estimated_bytes: u64,
    pub classification_entries: usize,
    pub classification_estimated_bytes: u64,
    pub classification_evictions: u64,
    pub classification_generation_invalidations: u64,
    pub destination_entries: usize,
    pub destination_estimated_bytes: u64,
    pub destination_evictions: u64,
    pub destination_clears: u64,
    pub dns_evictions: u64,
    pub dns_expirations: u64,
    pub dpi_entries: usize,
    pub dpi_estimated_bytes: u64,
    pub classifier_ipc_calls: u64,
    pub classifier_ipc_errors: u64,
    pub total_estimated_bytes: u64,
}

struct ClassifierIpcProbe {
    handle: Option<ClassifierHandle>,
    server: Option<JoinHandle<()>>,
    socket_path: PathBuf,
    calls: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
}

impl ClassifierIpcProbe {
    #[allow(clippy::too_many_lines)]
    fn new() -> Result<Self, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let base = if std::path::Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let socket_path = base.join(format!(
            "nqm-ms-{}-{}.sock",
            std::process::id(),
            stamp % 1_000_000
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            format!(
                "bind mock classifier socket {}: {error}",
                socket_path.display()
            )
        })?;
        let calls = Arc::new(AtomicU64::new(0));
        let errors = Arc::new(AtomicU64::new(0));
        let server_calls = Arc::clone(&calls);
        let server = std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let reader = BufReader::new(stream.try_clone().expect("clone classifier stream"));
            let mut writer = stream;
            let context = || RuleContext {
                instance_id: "memsim-classifier".to_owned(),
                rule_generation: 1,
                entitlement_epoch: 1,
                rule_version: "memsim".to_owned(),
                rule_revision: "memsim-1".to_owned(),
                edition: "community".to_owned(),
            };
            for line in reader.lines() {
                let Ok(line) = line else { break };
                let Ok(request) = serde_json::from_str::<ClientRequest>(&line) else {
                    break;
                };
                let response = match request {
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
                        server_calls.fetch_add(1, Ordering::Relaxed);
                        ServerResponse::Version {
                            request_id,
                            version: ClassifierVersion {
                                version: "memsim".to_owned(),
                                build: None,
                            },
                            rule_context: Some(context()),
                        }
                    }
                    ClientRequest::ClassifyBatch {
                        request_id,
                        request,
                    } => {
                        server_calls.fetch_add(1, Ordering::Relaxed);
                        ServerResponse::ClassificationBatch {
                            request_id,
                            result: ClassificationBatchResult {
                                rule_context: Some(context()),
                                entries: request
                                    .entries
                                    .into_iter()
                                    .map(|entry| WireResult {
                                        entry_id: entry.entry_id,
                                        application: Some(ClassifiedEntity {
                                            id: "app-ipc".to_owned(),
                                            confidence: 0.9,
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
                        }
                    }
                    _ => break,
                };
                if writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&response).unwrap_or_default()
                )
                .is_err()
                {
                    break;
                }
                let _ = writer.flush();
            }
        });
        let handle = ClassifierHandle::connect(socket_path.clone())
            .map_err(|error| format!("connect mock classifier socket: {error}"))?;
        Ok(Self {
            handle: Some(handle),
            server: Some(server),
            socket_path,
            calls,
            errors,
        })
    }

    fn classify(&mut self, domain: &str) {
        let Some(handle) = self.handle.as_ref() else {
            self.errors.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let input = ClassificationInput {
            domain: Some(domain),
            remote_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            remote_asn: None,
            remote_port: 443,
            protocol: 6,
            dpi: None,
            signatures: Vec::new(),
        };
        let (results, _) = handle.classify_many_with_context(&[input]);
        if results.first().is_none_or(Result::is_err) {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn stats(&self) -> (u64, u64) {
        (
            self.calls.load(Ordering::Relaxed),
            self.errors.load(Ordering::Relaxed),
        )
    }
}

impl Drop for ClassifierIpcProbe {
    fn drop(&mut self) {
        drop(self.handle.take());
        // ClassifierClient connects lazily; wake the accept loop if no client
        // ever connected so joining the mock server cannot block forever.
        let _ = std::os::unix::net::UnixStream::connect(&self.socket_path);
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

pub struct CollectorCacheProbe {
    flow_context: FlowContextCache,
    dns_cache: DnsDomainCache,
    classification: ClassificationCache,
    destination: DestinationEvidenceCache,
    dpi: DpiCacheProbe,
    classifier_ipc: Option<ClassifierIpcProbe>,
    classification_generation_ready: bool,
    flow_sequence: u64,
}

impl Default for CollectorCacheProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl CollectorCacheProbe {
    #[must_use]
    pub fn new() -> Self {
        Self {
            flow_context: FlowContextCache::default(),
            dns_cache: DnsDomainCache::default(),
            classification: ClassificationCache::default(),
            destination: DestinationEvidenceCache::default(),
            dpi: DpiCacheProbe::new(),
            classifier_ipc: None,
            classification_generation_ready: false,
            flow_sequence: 0,
        }
    }

    fn ensure_classification_generation(&mut self) {
        if self.classification_generation_ready {
            return;
        }
        let context = RuleContext {
            instance_id: "memsim-classifier".to_owned(),
            rule_generation: 1,
            entitlement_epoch: 1,
            rule_version: "memsim".to_owned(),
            rule_revision: "memsim-1".to_owned(),
            edition: "community".to_owned(),
        };
        self.classification.observe_generation(Some(&context));
        self.classification_generation_ready = true;
    }

    /// Exercise real Collector caches with one telemetry batch at a virtual time.
    ///
    /// # Errors
    ///
    /// Returns an error if the local mock classifier socket cannot be created.
    pub fn observe_batch(
        &mut self,
        batch: &TelemetryBatch,
        virtual_now: Instant,
    ) -> Result<(), String> {
        self.flow_context.observe(batch, virtual_now);
        self.dns_cache.observe(batch);
        self.ensure_classification_generation();
        self.dpi.memprobe_expire(virtual_now);
        let mut ipc_domain: Option<String> = None;
        for flow in &batch.flows {
            self.flow_sequence += 1;
            let sequence = self.flow_sequence;
            // Exercise the same bounded caches at a representative stride for
            // high-flow profiles; steady-state entries still reach each cap
            // under production-like rates.
            if sequence % 4 != 0 {
                continue;
            }
            let remote_ip =
                parse_ip(&flow.remote_ip).unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));
            let domain = batch
                .dns_observations
                .iter()
                .find(|dns| dns.answer_ip == flow.remote_ip)
                .map_or_else(
                    || format!("d{}.example.com", sequence % 5_000),
                    |dns| dns.domain.clone(),
                );
            if ipc_domain.is_none() {
                ipc_domain = Some(domain.clone());
            }
            let input = ClassificationInput {
                domain: Some(&domain),
                remote_ip,
                remote_asn: None,
                remote_port: u16::try_from(flow.remote_port).unwrap_or(443),
                protocol: u8::try_from(flow.protocol).unwrap_or(6),
                dpi: None,
                signatures: Vec::new(),
            };
            let key = ClassificationKey::new(&input, Some(&domain), None);
            let result = ClassificationResult {
                organization: Some(EntityClassification {
                    id: format!("org-{}", sequence % 100),
                    confidence: 0.9,
                }),
                application: Some(EntityClassification {
                    id: format!("app-{}", sequence % 200),
                    confidence: 0.92,
                }),
                traffic_class: None,
                traffic_role: Some("primary".to_owned()),
                protocol: Some(ProtocolClassification {
                    id: if flow.protocol == 17 { "quic" } else { "tls" }.to_owned(),
                    confidence: 0.95,
                }),
                evidence: vec![ClassificationEvidence {
                    evidence_type: "domain_application".to_owned(),
                    value: domain.clone(),
                    source: "memsim".to_owned(),
                    weight: 1.0,
                }],
            };
            self.classification.insert(key, result, true, virtual_now);
            let evidence = DeviceEvidenceResult {
                source: "memsim".to_owned(),
                field: "destination".to_owned(),
                value: domain.clone(),
                confidence: 0.9,
                rule_id: None,
                priority: 0,
                metadata: [("domain".to_owned(), domain.clone())].into(),
            };
            self.destination
                .memprobe_insert(domain.clone(), vec![evidence]);
            self.dpi
                .memprobe_observe(&batch.gateway_id, &batch.boot_id, sequence, virtual_now);
        }
        if let Some(domain) = ipc_domain {
            if self.classifier_ipc.is_none() {
                self.classifier_ipc = Some(ClassifierIpcProbe::new()?);
            }
            if let Some(ipc) = self.classifier_ipc.as_mut() {
                ipc.classify(&domain);
            }
        }
        Ok(())
    }

    pub fn expire(&mut self, now_ms: u64, virtual_now: Instant) {
        self.flow_context.memprobe_expire(virtual_now);
        self.dpi.memprobe_expire(virtual_now);
        self.dns_cache.observe(&TelemetryBatch {
            sent_at: now_ms,
            ..TelemetryBatch::default()
        });
    }

    #[must_use]
    pub fn snapshot(&self) -> CollectorCacheSnapshot {
        let (explicit, anonymous, identities, ambiguities) = self.flow_context.memprobe_stats();
        let flow_context_estimated_bytes = self.flow_context.memprobe_bytes();
        let dns_entries = self.dns_cache.entries.len();
        let dns_estimated_bytes = self.dns_cache.memprobe_bytes();
        let (classification_entries, classification_estimated_bytes) =
            self.classification.memprobe_stats();
        let classification_stats = self.classification.stats();
        let (destination_entries, destination_estimated_bytes) = self.destination.memprobe_stats();
        let (destination_evictions, destination_clears) = self.destination.memprobe_counters();
        let (dns_evictions, dns_expirations) = self.dns_cache.memprobe_counters();
        let (dpi_entries, dpi_estimated_bytes) = self.dpi.memprobe_stats();
        let (classifier_ipc_calls, classifier_ipc_errors) = self
            .classifier_ipc
            .as_ref()
            .map_or((0, 0), ClassifierIpcProbe::stats);
        let total_estimated_bytes = flow_context_estimated_bytes
            .saturating_add(dns_estimated_bytes)
            .saturating_add(classification_estimated_bytes)
            .saturating_add(destination_estimated_bytes)
            .saturating_add(dpi_estimated_bytes);
        CollectorCacheSnapshot {
            flow_context_explicit_entries: explicit,
            flow_context_anonymous_entries: anonymous,
            flow_context_identity_entries: identities,
            flow_context_ambiguities: ambiguities,
            flow_context_estimated_bytes,
            dns_entries,
            dns_estimated_bytes,
            classification_entries,
            classification_estimated_bytes,
            classification_evictions: classification_stats.evictions,
            classification_generation_invalidations: classification_stats.generation_invalidations,
            destination_entries,
            destination_estimated_bytes,
            destination_evictions,
            destination_clears,
            dns_evictions,
            dns_expirations,
            dpi_entries,
            dpi_estimated_bytes,
            classifier_ipc_calls,
            classifier_ipc_errors,
            total_estimated_bytes,
        }
    }
}

fn parse_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Verify an agent Bearer header through the same token hashing helper used by
/// the HTTP ingest path.
#[must_use]
pub fn verify_bearer_token(headers: &axum::http::HeaderMap, expected_hash: &[u8; 32]) -> bool {
    let Some(token) = crate::http_ingest::bearer_token(headers) else {
        return false;
    };
    let actual = crate::http_ingest::hash_token(token);
    bool::from(actual.ct_eq(expected_hash))
}

/// Create a temporary `HeaderMap` carrying a synthetic Bearer token.
#[must_use]
pub fn auth_header_for_token(token: &str) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    if let Ok(value) = axum::http::HeaderValue::from_str(&format!("Bearer {token}")) {
        headers.insert(axum::http::header::AUTHORIZATION, value);
    }
    headers
}

/// Hash a synthetic agent token with the Collector's real token hashing helper.
#[must_use]
pub fn hash_synthetic_token(token: &str) -> [u8; 32] {
    crate::http_ingest::hash_token(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_probe_without_observations_drops_without_hanging() {
        let probe = CollectorCacheProbe::new();
        let snapshot = probe.snapshot();
        assert_eq!(snapshot.classifier_ipc_calls, 0);
        drop(probe);
    }
}
