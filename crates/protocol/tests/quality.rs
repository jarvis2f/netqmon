use netqmon_protocol::policy::POLICY_WIRE_VERSION;
use netqmon_protocol::quality::{
    CONFIG_LIMIT, DECODED_LIMIT, LATENCY_BOUNDS_US, VERSION, WIRE_LIMIT, decode_batch, defaults,
    encode_batch, settings_hash, valid_id, valid_stream, validate_settings,
};
use netqmon_protocol::v1::quality_observation::Detail;
use netqmon_protocol::v1::{
    ActiveProbeWindow, FlowDelta, FlowSampleBatch, QualityBatch, QualityHealth, QualityMetrics,
    QualityObservation, QualitySettings, QualityTarget, TelemetryBatch,
};
use netqmon_protocol::{
    ContentEncoding, DecodeError, PROTOCOL_VERSION, decode_flow_sample_batch,
    decode_telemetry_batch, encode_flow_sample_batch, encode_telemetry_batch,
    validate_batch_metadata,
};
use prost::Message;
use sha2::{Digest, Sha256};

type SettingsMutation = fn(&mut QualitySettings);

fn valid_target(id: &str) -> QualityTarget {
    QualityTarget {
        id: id.to_owned(),
        label: "HTTPS probe".to_owned(),
        host: "example.com".to_owned(),
        family: "ipv4".to_owned(),
        method: "https".to_owned(),
        port: 443,
        path: "health".to_owned(),
        interval_seconds: 10,
        timeout_ms: 200,
        enabled: true,
        confirmed: true,
    }
}

fn settings_with_target(id: &str) -> QualitySettings {
    QualitySettings {
        enabled: true,
        passive_enabled: true,
        targets: vec![valid_target(id)],
        ..Default::default()
    }
}

fn settings_with_targets(count: usize) -> QualitySettings {
    QualitySettings {
        targets: (0..count)
            .map(|index| valid_target(&format!("target-{index}")))
            .collect(),
        ..Default::default()
    }
}

fn sample_batch() -> QualityBatch {
    QualityBatch {
        gateway_id: "gateway-a".to_owned(),
        boot_id: String::new(),
        stream_id: "0123456789abcdef0123456789abcdef".to_owned(),
        sequence: 1,
        quality_protocol_version: VERSION,
        sent_at_unix_ms: 1_700_000_000_000,
        observations: vec![QualityObservation {
            observed_at_ms: 1_700_000_000_000,
            path: "wan".to_owned(),
            family: "ipv4".to_owned(),
            client_id: "client-1".to_owned(),
            quality_flow_id: "quality-flow-1".to_owned(),
            grant_id: "grant-1".to_owned(),
            metrics: Some(QualityMetrics {
                attempts: 4,
                successes: 3,
                timeouts: 1,
                latency_sum_us: 12_000,
                latency_count: 3,
                latency_min_us: 1_000,
                latency_max_us: 8_000,
                histogram_schema: 1,
                histogram: vec![0, 1, 2, 1],
                jitter_sum_us: 500,
                jitter_count: 2,
                eligible: 5,
                observed: 4,
                excluded: 1,
                dropped: 0,
            }),
            detail: Some(Detail::Active(ActiveProbeWindow {
                target_id: "target-1".to_owned(),
                method: "https".to_owned(),
                outcome: "success".to_owned(),
                dns_us: Some(800),
                connect_us: Some(1_200),
                tls_us: Some(2_000),
                ttfb_us: Some(2_500),
                total_us: Some(3_000),
                status_code: Some(200),
                address: "192.0.2.1".to_owned(),
            })),
        }],
        health: Some(QualityHealth {
            dropped_windows: 2,
            reasons: vec!["pressure".to_owned()],
            sampling_level: Some(4),
        }),
    }
}

fn gateway_only_batch(gateway_id_len: usize) -> QualityBatch {
    QualityBatch {
        gateway_id: "a".repeat(gateway_id_len),
        ..Default::default()
    }
}

#[test]
fn constants_match_contract() {
    assert_eq!(VERSION, 2);
    assert_eq!(CONFIG_LIMIT, 32 * 1024);
    assert_eq!(WIRE_LIMIT, 128 * 1024);
    assert_eq!(DECODED_LIMIT, 512 * 1024);
    assert_eq!(
        LATENCY_BOUNDS_US,
        [
            100, 250, 500, 1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000, 256_000,
            512_000, 1_000_000, 2_000_000, 4_000_000, 8_000_000, 16_000_000, 32_000_000,
        ]
    );
    assert!(LATENCY_BOUNDS_US.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn defaults_enable_only_basic_passive_quality() {
    let settings = defaults();
    assert!(settings.enabled);
    assert!(settings.passive_enabled);
    assert!(!settings.active_enabled);
    assert!(!settings.deep_enabled);
    assert!(!settings.retransmission_enabled);
    assert!(!settings.congestion_enabled);
    assert_eq!(settings.upload_bps, 0);
    assert_eq!(settings.download_bps, 0);
    assert!(settings.targets.is_empty());
    assert_eq!(validate_settings(&settings), Ok(()));
}

#[test]
fn valid_stream_and_id_boundaries() {
    assert!(valid_stream("0123456789abcdef0123456789abcdef"));
    assert!(valid_stream("0123456789ABCDEF0123456789ABCDEF"));
    assert!(!valid_stream(""));
    assert!(!valid_stream("0123456789abcdef0123456789abcde"));
    assert!(!valid_stream("0123456789abcdef0123456789abcdef0"));
    assert!(!valid_stream("0123456789abcdef0123456789abcdeg"));
    assert!(!valid_stream("0123456789abcdef0123456789abcde\u{00e9}"));

    assert!(valid_id("a"));
    assert!(valid_id("A0._-"));
    assert!(valid_id(&"x".repeat(128)));
    assert!(!valid_id(""));
    assert!(!valid_id(&"x".repeat(129)));
    assert!(!valid_id("bad/id"));
    assert!(!valid_id("bad id"));
    assert!(!valid_id("caf\u{00e9}"));
}

#[test]
fn settings_serde_defaults_and_rejects_unknown_fields() {
    let empty: QualitySettings = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, QualitySettings::default());

    let passive: QualitySettings =
        serde_json::from_str(r#"{"enabled":true,"passive_enabled":true}"#).unwrap();
    assert_eq!(passive, defaults());

    let target: QualityTarget = serde_json::from_str(r#"{"id":"target-1"}"#).unwrap();
    assert_eq!(
        target,
        QualityTarget {
            id: "target-1".to_owned(),
            ..Default::default()
        }
    );

    let settings = settings_with_target("target-1");
    let json = serde_json::to_string(&settings).unwrap();
    assert_eq!(
        serde_json::from_str::<QualitySettings>(&json).unwrap(),
        settings
    );
    assert!(serde_json::from_str::<QualitySettings>(r#"{"future_field":true}"#).is_err());
    assert!(
        serde_json::from_str::<QualitySettings>(
            r#"{"targets":[{"id":"target-1","future_field":true}]}"#
        )
        .is_err()
    );
}

#[test]
fn validate_settings_accepts_boundary_values() {
    assert_eq!(validate_settings(&settings_with_target("target-1")), Ok(()));

    let mut settings = settings_with_target("target-1");
    settings.targets[0].host = "192.0.2.1".to_owned();
    assert_eq!(validate_settings(&settings), Ok(()));

    settings.targets[0].host = "2001:db8::1".to_owned();
    settings.targets[0].family = "ipv6".to_owned();
    assert_eq!(validate_settings(&settings), Ok(()));

    let max_host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_host.len(), 253);
    settings.targets[0].host = max_host;
    assert_eq!(validate_settings(&settings), Ok(()));

    let mut settings = settings_with_target("target-1");
    settings.targets[0].id = "x".repeat(128);
    settings.targets[0].label = "\u{00e9}".repeat(64);
    settings.targets[0].path = "x".repeat(15);
    settings.targets[0].port = 1;
    settings.targets[0].interval_seconds = 10;
    settings.targets[0].timeout_ms = 10_000;
    assert_eq!(validate_settings(&settings), Ok(()));

    settings.targets[0].path.clear();
    settings.targets[0].port = 65_535;
    settings.targets[0].interval_seconds = 86_400;
    settings.targets[0].timeout_ms = 200;
    assert_eq!(validate_settings(&settings), Ok(()));

    settings.targets[0].enabled = false;
    settings.targets[0].confirmed = false;
    assert_eq!(validate_settings(&settings), Ok(()));

    for method in ["icmp", "tcp", "dns", "https"] {
        let mut settings = settings_with_target("method-target");
        settings.targets[0].method = method.to_owned();
        settings.targets[0].port = if method == "icmp" { 0 } else { 53 };
        settings.targets[0].interval_seconds = if method == "icmp" { 2 } else { 10 };
        assert_eq!(
            validate_settings(&settings),
            Ok(()),
            "method {method} should accept its minimum interval"
        );
    }
}

#[test]
fn validate_settings_rejects_invalid_targets() {
    let base = settings_with_target("target-1");
    let invalid: Vec<(&str, SettingsMutation)> = vec![
        ("empty id", |settings| settings.targets[0].id.clear()),
        ("oversized id", |settings| {
            settings.targets[0].id = "x".repeat(129);
        }),
        ("id with slash", |settings| {
            settings.targets[0].id = "bad/id".to_owned();
        }),
        ("oversized label", |settings| {
            settings.targets[0].label = "x".repeat(129);
        }),
        ("label control character", |settings| {
            settings.targets[0].label = "bad\nlabel".to_owned();
        }),
        ("empty host", |settings| settings.targets[0].host.clear()),
        ("oversized host", |settings| {
            settings.targets[0].host = "x".repeat(254);
        }),
        ("leading hyphen host label", |settings| {
            settings.targets[0].host = "-example.com".to_owned();
        }),
        ("trailing hyphen host label", |settings| {
            settings.targets[0].host = "example-.com".to_owned();
        }),
        ("empty host label", |settings| {
            settings.targets[0].host = "example..com".to_owned();
        }),
        ("oversized host label", |settings| {
            settings.targets[0].host = format!("{}.com", "x".repeat(64));
        }),
        ("underscore in host", |settings| {
            settings.targets[0].host = "bad_host.example".to_owned();
        }),
        ("space in host", |settings| {
            settings.targets[0].host = "bad host.example".to_owned();
        }),
        ("wrong family case", |settings| {
            settings.targets[0].family = "IPv4".to_owned();
        }),
        ("empty family", |settings| {
            settings.targets[0].family.clear();
        }),
        ("unknown method", |settings| {
            settings.targets[0].method = "udp".to_owned();
        }),
        ("empty method", |settings| {
            settings.targets[0].method.clear();
        }),
        ("zero port", |settings| settings.targets[0].port = 0),
        ("oversized port", |settings| {
            settings.targets[0].port = 65_536;
        }),
        ("oversized path", |settings| {
            settings.targets[0].path = "x".repeat(16);
        }),
        ("path with slash", |settings| {
            settings.targets[0].path = "bad/path".to_owned();
        }),
        ("interval below minimum", |settings| {
            settings.targets[0].interval_seconds = 9;
        }),
        ("interval above maximum", |settings| {
            settings.targets[0].interval_seconds = 86_401;
        }),
        ("timeout below minimum", |settings| {
            settings.targets[0].timeout_ms = 199;
        }),
        ("timeout above maximum", |settings| {
            settings.targets[0].timeout_ms = 10_001;
        }),
        ("enabled but unconfirmed", |settings| {
            settings.targets[0].confirmed = false;
        }),
    ];

    for (name, mutate) in invalid {
        let mut settings = base.clone();
        mutate(&mut settings);
        assert_eq!(
            validate_settings(&settings),
            Err("invalid_target"),
            "{name} should be rejected as an invalid target"
        );
    }

    let mut icmp = settings_with_target("icmp-target");
    icmp.targets[0].method = "icmp".to_owned();
    icmp.targets[0].interval_seconds = 1;
    assert_eq!(validate_settings(&icmp), Err("invalid_target"));
}

#[test]
fn validate_settings_enforces_target_count_and_encoded_limit() {
    let mut at_target_limit = settings_with_targets(8);
    assert_eq!(validate_settings(&at_target_limit), Ok(()));
    at_target_limit.targets.push(valid_target("target-8"));
    assert_eq!(validate_settings(&at_target_limit), Err("target_limit"));

    let mut duplicate = settings_with_targets(2);
    duplicate.targets[1].id = duplicate.targets[0].id.clone();
    assert_eq!(validate_settings(&duplicate), Err("invalid_target"));

    let at_config_limit = QualitySettings {
        targets: vec![QualityTarget {
            label: "x".repeat(16_378),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(at_config_limit.encoded_len(), CONFIG_LIMIT / 2);
    assert_eq!(
        validate_settings(&at_config_limit),
        Err("invalid_target"),
        "encoded length equal to the limit should reach target validation"
    );

    let over_config_limit = QualitySettings {
        targets: vec![QualityTarget {
            label: "x".repeat(16_379),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(over_config_limit.encoded_len(), CONFIG_LIMIT / 2 + 1);
    assert_eq!(validate_settings(&over_config_limit), Err("target_limit"));
}

#[test]
fn validate_settings_congestion_requires_active_confirmed_target() {
    let mut settings = settings_with_target("target-1");
    settings.active_enabled = true;
    settings.congestion_enabled = true;
    assert_eq!(validate_settings(&settings), Ok(()));

    settings.active_enabled = false;
    assert_eq!(validate_settings(&settings), Err("active_targets_required"));

    let mut no_targets = defaults();
    no_targets.active_enabled = true;
    no_targets.congestion_enabled = true;
    assert_eq!(
        validate_settings(&no_targets),
        Err("active_targets_required")
    );

    let mut disabled_target = settings_with_target("target-1");
    disabled_target.active_enabled = true;
    disabled_target.congestion_enabled = true;
    disabled_target.targets[0].enabled = false;
    disabled_target.targets[0].confirmed = false;
    assert_eq!(
        validate_settings(&disabled_target),
        Err("active_targets_required")
    );
}

#[test]
fn settings_hash_is_sha256_of_protobuf() {
    assert_eq!(
        settings_hash(&QualitySettings::default()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        settings_hash(&defaults()),
        "8fe546efcd4214f28b1f61e7af7c4556c71fb30268334100adffe877796bf150"
    );

    let settings = settings_with_target("target-1");
    let hash = settings_hash(&settings);
    assert_eq!(hash.len(), 64);
    assert!(
        hash.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    let mut expected = String::new();
    for byte in Sha256::digest(settings.encode_to_vec()) {
        use std::fmt::Write as _;
        write!(expected, "{byte:02x}").unwrap();
    }
    assert_eq!(hash, expected);

    let mut changed = settings.clone();
    changed.targets[0].label.push('!');
    assert_ne!(settings_hash(&changed), hash);

    let mut changed = settings.clone();
    changed.download_bps = 1;
    assert_ne!(settings_hash(&changed), hash);
}

#[test]
fn coverage_breakdown_preserves_legacy_reason_encoding() {
    use netqmon_protocol::v1::QualityCoverage;
    #[derive(Clone, PartialEq, Message)]
    struct LegacyCoverage {
        #[prost(string, repeated, tag = "1")]
        reasons: Vec<String>,
    }
    let old = LegacyCoverage {
        reasons: vec!["event_drop".into()],
    };
    let bytes = old.encode_to_vec();
    let mut coverage = QualityCoverage::decode(bytes.as_slice()).unwrap();
    assert_eq!(coverage.encode_to_vec(), bytes);
    coverage.rate_drops = 8;
    coverage.ring_drops = 1;
    coverage.pending_drops = 2;
    let extended = coverage.encode_to_vec();
    assert_eq!(LegacyCoverage::decode(extended.as_slice()).unwrap(), old);
    assert_eq!(
        QualityCoverage::decode(extended.as_slice()).unwrap(),
        coverage
    );
}

#[test]
fn quality_health_sampling_level_is_optional_and_roundtrips() {
    let legacy = QualityBatch {
        health: Some(QualityHealth {
            dropped_windows: 2,
            reasons: vec!["pressure".to_owned()],
            sampling_level: None,
        }),
        ..sample_batch()
    };
    let encoded = encode_batch(&legacy).unwrap();
    let decoded = decode_batch(&encoded.body, encoded.encoding).unwrap();
    assert_eq!(
        decoded.health.as_ref().unwrap().sampling_level,
        None,
        "old frames without field 3 must decode as None"
    );
    assert_eq!(QualityHealth::default().sampling_level, None);

    for level in 0..=6_u32 {
        let mut batch = legacy.clone();
        batch.health.as_mut().unwrap().sampling_level = Some(level);
        let encoded = encode_batch(&batch).unwrap();
        let decoded = decode_batch(&encoded.body, encoded.encoding).unwrap();
        assert_eq!(decoded, batch);
        assert_eq!(
            decoded.health.as_ref().unwrap().sampling_level,
            Some(level),
            "level {level} must preserve explicit presence"
        );
    }
}

#[test]
fn small_batch_is_identity_and_large_batch_zstd_roundtrip() {
    let small = sample_batch();
    assert!(small.encoded_len() < 1024);
    let encoded = encode_batch(&small).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Identity);
    assert_eq!(
        decode_batch(&encoded.body, ContentEncoding::Identity).unwrap(),
        small
    );
    assert_eq!(
        decode_batch(&encoded.body, encoded.encoding).unwrap(),
        small
    );

    let mut large = sample_batch();
    for index in 0..16 {
        let mut observation = large.observations[0].clone();
        observation.client_id = format!("client-{index}");
        observation.quality_flow_id = format!("quality-flow-{index}");
        large.observations.push(observation);
    }
    assert!(large.encoded_len() >= 1024);
    let encoded = encode_batch(&large).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Zstd);
    assert_eq!(encoded.encoding.http_value(), Some("zstd"));
    assert_eq!(
        ContentEncoding::from_http_value(Some("zstd")).unwrap(),
        ContentEncoding::Zstd
    );
    assert_eq!(
        decode_batch(&encoded.body, encoded.encoding).unwrap(),
        large
    );
}

#[test]
fn batch_encoding_threshold_and_wire_limits() {
    let below_threshold = gateway_only_batch(1020);
    assert_eq!(below_threshold.encoded_len(), 1023);
    let encoded = encode_batch(&below_threshold).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Identity);
    assert_eq!(
        decode_batch(&encoded.body, encoded.encoding).unwrap(),
        below_threshold
    );

    let at_threshold = gateway_only_batch(1021);
    assert_eq!(at_threshold.encoded_len(), 1024);
    let encoded = encode_batch(&at_threshold).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Zstd);
    assert_eq!(
        decode_batch(&encoded.body, encoded.encoding).unwrap(),
        at_threshold
    );

    let at_wire_limit = gateway_only_batch(131_068);
    assert_eq!(at_wire_limit.encoded_len(), WIRE_LIMIT);
    let identity_body = at_wire_limit.encode_to_vec();
    assert_eq!(identity_body.len(), WIRE_LIMIT);
    assert_eq!(
        decode_batch(&identity_body, ContentEncoding::Identity).unwrap(),
        at_wire_limit
    );

    let over_wire_limit = gateway_only_batch(131_069);
    assert_eq!(over_wire_limit.encoded_len(), WIRE_LIMIT + 1);
    let identity_body = over_wire_limit.encode_to_vec();
    assert!(matches!(
        decode_batch(&identity_body, ContentEncoding::Identity),
        Err(DecodeError::TooLarge)
    ));
    assert!(matches!(
        decode_batch(&vec![0u8; WIRE_LIMIT + 1], ContentEncoding::Zstd),
        Err(DecodeError::TooLarge)
    ));
}

#[test]
fn zstd_decoded_limit_boundary_and_malformed_payloads() {
    let at_decoded_limit = gateway_only_batch(524_284);
    assert_eq!(at_decoded_limit.encoded_len(), DECODED_LIMIT);
    let encoded = encode_batch(&at_decoded_limit).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Zstd);
    assert!(encoded.body.len() <= WIRE_LIMIT);
    assert_eq!(
        decode_batch(&encoded.body, encoded.encoding).unwrap(),
        at_decoded_limit
    );

    let over_decoded_limit = gateway_only_batch(524_285);
    assert_eq!(over_decoded_limit.encoded_len(), DECODED_LIMIT + 1);
    let encoded = encode_batch(&over_decoded_limit).unwrap();
    assert_eq!(encoded.encoding, ContentEncoding::Zstd);
    assert!(encoded.body.len() <= WIRE_LIMIT);
    assert!(matches!(
        decode_batch(&encoded.body, encoded.encoding),
        Err(DecodeError::TooLarge)
    ));

    assert!(matches!(
        decode_batch(&[0xff], ContentEncoding::Identity),
        Err(DecodeError::Protobuf(_))
    ));
    let compressed_invalid = zstd::stream::encode_all(&[0xffu8][..], 3).unwrap();
    assert!(matches!(
        decode_batch(&compressed_invalid, ContentEncoding::Zstd),
        Err(DecodeError::Protobuf(_))
    ));
    assert!(matches!(
        decode_batch(&[0xff; 4], ContentEncoding::Zstd),
        Err(DecodeError::Decompression(_))
    ));
}

#[test]
fn legacy_telemetry_and_sample_messages_are_independent() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(POLICY_WIRE_VERSION, 1);

    let telemetry = TelemetryBatch {
        gateway_id: "gateway-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 7,
        sent_at: 1_700_000_000_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        flows: vec![FlowDelta {
            ip_version: 4,
            protocol: 17,
            client_ip: vec![192, 0, 2, 10],
            client_port: 53_000,
            remote_ip: vec![198, 51, 100, 53],
            remote_port: 53,
            direction: 1,
            download_bytes: 20,
            packets: 2,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(validate_batch_metadata(&telemetry), Ok(()));

    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        let encoded = encode_telemetry_batch(&telemetry, threshold).unwrap();
        assert_eq!(encoded.encoding, encoding);
        assert_eq!(
            decode_telemetry_batch(&encoded.body, encoded.encoding).unwrap(),
            telemetry
        );
    }

    let samples = FlowSampleBatch {
        gateway_id: "gateway-1".to_owned(),
        boot_id: "boot-1".to_owned(),
        sequence: 3,
        sent_at: 1_700_000_000_000,
        agent_version: "0.1.0".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        samples: vec![],
    };
    for (threshold, encoding) in [
        (usize::MAX, ContentEncoding::Identity),
        (1, ContentEncoding::Zstd),
    ] {
        let encoded = encode_flow_sample_batch(&samples, threshold).unwrap();
        assert_eq!(encoded.encoding, encoding);
        assert_eq!(
            decode_flow_sample_batch(&encoded.body, encoded.encoding).unwrap(),
            samples
        );
    }

    let large_telemetry = TelemetryBatch {
        agent_version: "v".repeat(DECODED_LIMIT + 1),
        ..telemetry
    };
    assert_eq!(validate_batch_metadata(&large_telemetry), Ok(()));

    let identity = encode_telemetry_batch(&large_telemetry, usize::MAX).unwrap();
    assert_eq!(identity.encoding, ContentEncoding::Identity);
    assert!(identity.body.len() > WIRE_LIMIT);
    assert_eq!(
        decode_telemetry_batch(&identity.body, identity.encoding).unwrap(),
        large_telemetry
    );
    assert!(matches!(
        decode_batch(&identity.body, identity.encoding),
        Err(DecodeError::TooLarge)
    ));

    let compressed = encode_telemetry_batch(&large_telemetry, 1).unwrap();
    assert_eq!(compressed.encoding, ContentEncoding::Zstd);
    assert!(compressed.body.len() <= WIRE_LIMIT);
    assert_eq!(
        decode_telemetry_batch(&compressed.body, compressed.encoding).unwrap(),
        large_telemetry
    );
    assert!(matches!(
        decode_batch(&compressed.body, compressed.encoding),
        Err(DecodeError::TooLarge)
    ));
}
