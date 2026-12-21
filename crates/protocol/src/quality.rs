use crate::{ContentEncoding, DecodeError, EncodeError, EncodedTelemetryBatch, codec, v1::*};
use prost::Message;
use sha2::{Digest, Sha256};

pub const VERSION: u32 = 2;
pub const CONFIG_LIMIT: usize = 32768;
pub const WIRE_LIMIT: usize = 128 * 1024;
pub const DECODED_LIMIT: usize = 512 * 1024;
pub const LATENCY_BOUNDS_US: [u64; 19] = [
    100, 250, 500, 1000, 2000, 4000, 8000, 16000, 32000, 64000, 128000, 256000, 512000, 1000000,
    2000000, 4000000, 8000000, 16000000, 32000000,
];

impl QualityCoverage {
    #[must_use]
    pub fn drop_counts(&self) -> [(&'static str, u64); 9] {
        [
            ("map_drops", self.map_drops),
            ("rate_drops", self.rate_drops),
            ("contention_drops", self.contention_drops),
            ("ring_drops", self.ring_drops),
            ("decode_drops", self.decode_drops),
            ("pending_drops", self.pending_drops),
            ("tcp_drops", self.tcp_drops),
            ("dns_drops", self.dns_drops),
            ("window_drops", self.window_drops),
        ]
    }
}

pub fn defaults() -> QualitySettings {
    QualitySettings {
        enabled: true,
        passive_enabled: true,
        ..Default::default()
    }
}
pub fn settings_hash(settings: &QualitySettings) -> String {
    Sha256::digest(settings.encode_to_vec())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub fn encode_batch(batch: &QualityBatch) -> Result<EncodedTelemetryBatch, EncodeError> {
    codec::encode_message(batch, 1024)
}
pub fn decode_batch(bytes: &[u8], encoding: ContentEncoding) -> Result<QualityBatch, DecodeError> {
    if bytes.len() > WIRE_LIMIT {
        return Err(DecodeError::TooLarge);
    }
    codec::decode_limited(bytes, encoding, DECODED_LIMIT as u64)
}
pub fn valid_stream(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn validate_settings(s: &QualitySettings) -> Result<(), &'static str> {
    if s.targets.len() > 8 || s.encoded_len() > CONFIG_LIMIT / 2 {
        return Err("target_limit");
    }
    for (i, t) in s.targets.iter().enumerate() {
        if !valid_id(&t.id)
            || s.targets[..i].iter().any(|x| x.id == t.id)
            || t.label.len() > 128
            || t.label.chars().any(char::is_control)
            || (t.host == "upstream-gateway.invalid" && t.method != "icmp")
            || (t.host == "system-dns.invalid" && (t.method != "dns" || t.port != 53))
            || t.host.is_empty()
            || t.host.len() > 253
            || !(t.host.parse::<std::net::IpAddr>().is_ok()
                || t.host.split('.').all(|x| {
                    !x.is_empty()
                        && x.len() <= 63
                        && !x.starts_with('-')
                        && !x.ends_with('-')
                        && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
            || !matches!(t.family.as_str(), "ipv4" | "ipv6")
            || (!t.path.is_empty() && (!valid_id(&t.path) || t.path.len() > 15))
            || !matches!(t.method.as_str(), "icmp" | "tcp" | "dns" | "https")
            || (t.method != "icmp" && !(1..=65535).contains(&t.port))
            || t.interval_seconds < if t.method == "icmp" { 2 } else { 10 }
            || t.interval_seconds > 86400
            || !(200..=10000).contains(&t.timeout_ms)
            || (t.enabled && !t.confirmed)
        {
            return Err("invalid_target");
        }
    }
    if s.congestion_enabled
        && (!s.active_enabled || !s.targets.iter().any(|t| t.enabled && t.confirmed))
    {
        return Err("active_targets_required");
    }
    Ok(())
}

/// Direction-independent lifetime identity shared by traffic and quality reports.
/// Addresses are the canonical network-order bytes carried by FlowDelta.
pub fn attribution_key(boot_id: &str, flow: &crate::v1::FlowDelta) -> Vec<u8> {
    let mut hash = Sha256::new();
    for value in [boot_id.as_bytes(), &flow.client_ip, &flow.remote_ip] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    hash.update(flow.client_port.to_be_bytes());
    hash.update(flow.remote_port.to_be_bytes());
    hash.update(flow.protocol.to_be_bytes());
    hash.update(flow.first_seen_unix_ms.to_be_bytes());
    hash.finalize().to_vec()
}
