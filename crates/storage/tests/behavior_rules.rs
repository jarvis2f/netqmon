//! Unit and property tests for Phase 1 traffic behavior feature extraction,
//! candidate pre-filtering, and fixed-point rules (`TB-12`).

#![allow(clippy::too_many_lines)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netqmon_storage::behavior::rules::{
    BehaviorLedgerKey, BehaviorLedgerTotals, BehaviorRuleConfig, DEFAULT_ACTIVE_MINUTE_BYTES,
    DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES, DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES,
    DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES, DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS,
    DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES, DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
    DEFAULT_RULE_VERSION, DEFAULT_SUSTAINED_MIN_BYTES, TB_V2_RULE_VERSION, complete_coverage,
    default_sensitivity_configs, encode_jsonl, evaluate_behavior,
    evaluate_device_multi_peer_upload, evaluate_multi_peer_upload, evaluate_rules_for_group,
    evaluate_sensitivity_matrix, evaluate_sustained_bidirectional, evaluate_sustained_download,
    evaluate_sustained_upload, is_device_any_rule_candidate, is_device_candidate_for_rule,
    summarize_ledger,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorContribRecord, BehaviorDetailLoss,
    BehaviorFeatureSummary, BehaviorGroupKey, BehaviorReasonCode, BehaviorRuleId, BehaviorScope,
    BehaviorWindow, CanonicalIp, DeviceGroupKey, Direction, FeatureInput, PortGroupKey,
};
use netqmon_storage::engine::session_id_string;
use netqmon_storage::engine::{ApplicationId, DeviceId, FlowSessionKey, GatewayId, IpVersion};

const MINUTE_MS: i64 = 60_000;
const BASE_MS: i64 = 86_400_000;

fn std_window() -> BehaviorWindow {
    BehaviorWindow::new(BASE_MS, BASE_MS + 10 * MINUTE_MS).unwrap()
}

/// Maps index into RFC 5737 TEST-NET-1/2/3 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`)
/// and falls back to RFC 3849 `2001:db8::` above 767.
fn doc_remote_ip(index: u32) -> CanonicalIp {
    let octet = u8::try_from(index % 256).unwrap();
    let ip = match index / 256 {
        0 => IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)),
        1 => IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet)),
        2 => IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet)),
        _ => {
            let hi = u16::try_from((index >> 16) & 0xffff).unwrap();
            let lo = u16::try_from(index & 0xffff).unwrap();
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, hi, lo))
        }
    };
    CanonicalIp::from(ip)
}

fn doc_client_ip(host: u8) -> CanonicalIp {
    CanonicalIp::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)))
}

#[allow(clippy::too_many_arguments)]
fn make_slice(
    minute_idx: i64,
    gateway_id: GatewayId,
    device_id: DeviceId,
    scope: BehaviorScope,
    client_ip: CanonicalIp,
    client_port: u16,
    remote_ip: CanonicalIp,
    remote_port: u16,
    protocol: u8,
    direction: Direction,
    started_at_ms: u64,
    upload_bytes: u64,
    download_bytes: u64,
    is_unknown: bool,
) -> FeatureInput {
    let ip_version = match (client_ip.get(), remote_ip.get()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => IpVersion::V4,
        _ => IpVersion::V6,
    };
    let key = FlowSessionKey {
        gateway_id,
        ip_version,
        protocol,
        client_ip: client_ip.get(),
        client_port,
        remote_ip: remote_ip.get(),
        remote_port,
        direction,
        started_at_ms,
    };
    let gw_label = format!("gw-{}", gateway_id.0);
    BehaviorContribRecord {
        window_minute_ms: BASE_MS + minute_idx * MINUTE_MS,
        gateway_id,
        device_id,
        scope,
        session_id: session_id_string(&key, &gw_label),
        client_ip,
        client_port,
        remote_ip,
        remote_port,
        protocol,
        direction,
        started_at_ms,
        upload_bytes,
        download_bytes,
        application_id: ApplicationId(if is_unknown { 0 } else { 7 }),
        is_unknown,
    }
}

/// Builds a synthetic `MultiPeerUpload` port dataset with exact controllable parameters.
#[allow(clippy::too_many_arguments)]
fn build_multi_peer_slices(
    peer_count: u32,
    total_upload_bytes: u64,
    total_download_bytes: u64,
    top10_total_bytes: u64,
    active_minutes: usize,
    minute_bytes: u64,
    below_threshold_minute_bytes: u64,
) -> Vec<FeatureInput> {
    assert!(peer_count >= 10);
    assert!(active_minutes <= 10);
    assert!(top10_total_bytes <= total_upload_bytes);

    let gw = GatewayId(1);
    let dev = DeviceId(10);
    let client = doc_client_ip(10);
    let client_port = 40_000;

    let mut per_peer_upload = vec![0_u64; usize::try_from(peer_count).unwrap()];
    let top_each = top10_total_bytes / 10;
    let top_rem = top10_total_bytes % 10;
    for (idx, slot) in per_peer_upload.iter_mut().take(10).enumerate() {
        *slot = top_each + u64::from(u64::try_from(idx).unwrap() < top_rem);
    }

    let rest_count = usize::try_from(peer_count).unwrap() - 10;
    let rest_total = total_upload_bytes - top10_total_bytes;
    let rest_each = rest_total / u64::try_from(rest_count).unwrap();
    let rest_rem = rest_total % u64::try_from(rest_count).unwrap();
    for (idx, slot) in per_peer_upload.iter_mut().skip(10).enumerate() {
        *slot = rest_each + u64::from(u64::try_from(idx).unwrap() < rest_rem);
    }

    // Ensure top10 peers really are the top 10 by checking rest_max <= top_min.
    let top_min = *per_peer_upload[..10].iter().min().unwrap();
    let rest_max = *per_peer_upload[10..].iter().max().unwrap();
    assert!(
        top_min >= rest_max,
        "test builder invariant: top10 min {top_min} must be >= rest max {rest_max}"
    );

    // Assign each peer to a minute so active_minutes get `minute_bytes` (or more)
    // and inactive minutes get <= `below_threshold_minute_bytes`.
    let mut slices = Vec::with_capacity(per_peer_upload.len() + 2);
    let mut minute_totals = [0_u64; 10];
    for (idx, &bytes) in per_peer_upload.iter().enumerate() {
        let minute_idx = if active_minutes == 0 {
            0
        } else {
            idx % active_minutes
        };
        minute_totals[minute_idx] += bytes;
        slices.push(make_slice(
            i64::try_from(minute_idx).unwrap(),
            gw,
            dev,
            BehaviorScope::Internet,
            client,
            client_port,
            doc_remote_ip(u32::try_from(idx).unwrap()),
            443,
            17,
            Direction::Upload,
            1_000,
            bytes,
            0,
            false,
        ));
    }

    // Verify active minutes meet `minute_bytes` if active_minutes > 0.
    for (m, &total) in minute_totals.iter().take(active_minutes).enumerate() {
        assert!(
            total >= minute_bytes,
            "minute {m} got {total} < {minute_bytes}"
        );
    }
    let _ = below_threshold_minute_bytes;

    if total_download_bytes > 0 {
        slices.push(make_slice(
            0,
            gw,
            dev,
            BehaviorScope::Internet,
            client,
            client_port,
            doc_remote_ip(0),
            443,
            17,
            Direction::Download,
            1_000,
            0,
            total_download_bytes,
            false,
        ));
    }

    slices
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn shuffle_deterministic(items: &mut [FeatureInput], seed: u64) {
    let mut rng = seed;
    for i in (1..items.len()).rev() {
        let j = usize::try_from(xorshift64(&mut rng)).unwrap() % (i + 1);
        items.swap(i, j);
    }
}

#[test]
fn permutation_invariance_produces_byte_identical_jsonl() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    let mut base = Vec::new();
    // Gateway 1, Device 1: Upload + Download + Unspecified + Internal + Zero-byte + Out-of-window
    for m in 0..8 {
        base.push(make_slice(
            m,
            GatewayId(1),
            DeviceId(1),
            BehaviorScope::Internet,
            doc_client_ip(1),
            51_000,
            doc_remote_ip(u32::try_from(m).unwrap()),
            443,
            6,
            Direction::Upload,
            100,
            10_000_000,
            0,
            m % 2 == 0,
        ));
        base.push(make_slice(
            m,
            GatewayId(1),
            DeviceId(1),
            BehaviorScope::Internet,
            doc_client_ip(1),
            51_000,
            doc_remote_ip(u32::try_from(m).unwrap()),
            443,
            6,
            Direction::Download,
            100,
            0,
            500_000,
            false,
        ));
    }
    base.push(make_slice(
        9,
        GatewayId(1),
        DeviceId(1),
        BehaviorScope::Internet,
        CanonicalIp::from("::ffff:192.0.2.1".parse::<IpAddr>().unwrap()),
        0,
        CanonicalIp::from("2001:db8::99".parse::<IpAddr>().unwrap()),
        80,
        17,
        Direction::Unspecified,
        200,
        300_000,
        200_000,
        true,
    ));
    // Gateway 2, same DeviceId(1) and same IP
    base.push(make_slice(
        0,
        GatewayId(2),
        DeviceId(1),
        BehaviorScope::Internet,
        doc_client_ip(1),
        51_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        100,
        75_000_000,
        0,
        false,
    ));
    // Non-Internet and zero-byte noise
    base.push(make_slice(
        0,
        GatewayId(1),
        DeviceId(1),
        BehaviorScope::Internal,
        doc_client_ip(1),
        51_000,
        doc_remote_ip(5),
        443,
        6,
        Direction::Upload,
        100,
        99_000_000,
        0,
        false,
    ));
    base.push(make_slice(
        0,
        GatewayId(1),
        DeviceId(1),
        BehaviorScope::Internet,
        doc_client_ip(1),
        51_000,
        doc_remote_ip(50),
        443,
        6,
        Direction::Upload,
        100,
        0,
        0,
        false,
    ));

    let expected_out = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &base);
    let expected_jsonl = encode_jsonl(&expected_out.records).unwrap();
    assert!(!expected_jsonl.is_empty());

    let mut reversed = base.clone();
    reversed.reverse();
    let rev_out = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &reversed);
    assert_eq!(encode_jsonl(&rev_out.records).unwrap(), expected_jsonl);

    for seed in [1_u64, 42, 1337, 0xdead_beef_cafe_babe] {
        let mut shuffled = base.clone();
        shuffle_deterministic(&mut shuffled, seed);
        let out = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &shuffled);
        assert_eq!(encode_jsonl(&out.records).unwrap(), expected_jsonl);
    }
}

#[test]
fn multi_peer_upload_exact_boundaries() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    // 1. Exact passing boundary across all 5 conditions:
    //    500 remote IPs, 67_108_864 upload, 70% upload share (download = 28_760_941 => 67_108_864*100 >= (67_108_864+28_760_941)*70),
    //    top10 = 33_554_432 (exact 50% of 67_108_864), 5 active minutes.
    //    Wait: 67_108_864 * 30 / 70 = 28_760_941.714... so download = 28_760_941 gives >70%, download = 28_760_942 gives <70%!
    //    For exact 70%, pick upload = 70_000_000 (>= 67_108_864), download = 30_000_000, top10 = 35_000_000.
    let exact_slices =
        build_multi_peer_slices(500, 70_000_000, 30_000_000, 35_000_000, 5, 65_536, 0);
    let out = evaluate_behavior(
        window,
        coverage.clone(),
        budget,
        config.clone(),
        &exact_slices,
    );
    assert_eq!(out.coverage.completeness, BehaviorCompleteness::Complete);
    let port_rec = out
        .records
        .iter()
        .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
        .unwrap();
    assert_eq!(port_rec.rules.len(), 1);
    assert_eq!(
        port_rec.rules[&BehaviorRuleId::MultiPeerUpload].rule_version,
        DEFAULT_RULE_VERSION
    );
    assert!(port_rec.rules[&BehaviorRuleId::MultiPeerUpload].hit);

    // Also verify Device group omits MultiPeerUpload and emits SustainedUpload/SustainedDownload.
    let dev_rec = out
        .records
        .iter()
        .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
        .unwrap();
    assert!(!dev_rec.rules.contains_key(&BehaviorRuleId::MultiPeerUpload));
    assert!(dev_rec.rules.contains_key(&BehaviorRuleId::SustainedUpload));
    assert!(
        dev_rec
            .rules
            .contains_key(&BehaviorRuleId::SustainedDownload)
    );

    // 2. distinct_remote_ips: 499 fails, 500 passes, 501 passes
    for (peers, expected_hit) in [(499, false), (500, true), (501, true)] {
        let s = build_multi_peer_slices(peers, 70_000_000, 30_000_000, 35_000_000, 5, 65_536, 0);
        let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec = o
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec.features.distinct_remote_ips, u64::from(peers));
        assert_eq!(
            rec.rules[&BehaviorRuleId::MultiPeerUpload].hit,
            expected_hit,
            "peers={peers}"
        );
    }

    // 3. upload_bytes: 67_108_863 fails, 67_108_864 passes, 67_108_865 passes (download=0)
    for (upload, expected_hit) in [
        (DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES - 1, false),
        (DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES, true),
        (DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES + 1, true),
    ] {
        let s = build_multi_peer_slices(500, upload, 0, upload / 2, 5, 65_536, 0);
        let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec = o
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec.features.upload_bytes, upload);
        assert_eq!(
            rec.rules[&BehaviorRuleId::MultiPeerUpload].hit,
            expected_hit,
            "upload={upload}"
        );
    }

    // 4. upload share == 70% (30_000_000 download -> hit), -1 byte download -> hit, +1 byte download -> miss
    for (download, expected_hit) in [(29_999_999, true), (30_000_000, true), (30_000_001, false)] {
        let s = build_multi_peer_slices(500, 70_000_000, download, 35_000_000, 5, 65_536, 0);
        let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec = o
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(
            rec.rules[&BehaviorRuleId::MultiPeerUpload].hit,
            expected_hit,
            "download={download}"
        );
    }

    // 5. top10 share == 50% (35_000_000 -> hit), -1 -> hit, +1 -> miss
    for (top10, expected_hit) in [(34_999_999, true), (35_000_000, true), (35_000_001, false)] {
        let s = build_multi_peer_slices(500, 70_000_000, 30_000_000, top10, 5, 65_536, 0);
        let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec = o
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec.features.top10_peer_upload_bytes, top10);
        assert_eq!(
            rec.rules[&BehaviorRuleId::MultiPeerUpload].hit,
            expected_hit,
            "top10={top10}"
        );
    }

    // 6. active_upload_minutes: 4 active + 1 sub-threshold (65_535) fails; 5 active passes; 6 active passes
    {
        let mut s = build_multi_peer_slices(500, 70_000_000, 0, 30_000_000, 4, 65_536, 0);
        // Add a 5th minute with exactly 65_535 bytes (1 byte below DEFAULT_ACTIVE_MINUTE_BYTES)
        s.push(make_slice(
            4,
            GatewayId(1),
            DeviceId(10),
            BehaviorScope::Internet,
            doc_client_ip(10),
            40_000,
            doc_remote_ip(0),
            443,
            17,
            Direction::Upload,
            1_000,
            DEFAULT_ACTIVE_MINUTE_BYTES - 1,
            0,
            false,
        ));
        let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec = o
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec.features.active_upload_minutes, 4);
        assert!(!rec.rules[&BehaviorRuleId::MultiPeerUpload].hit);

        // Add 1 more byte in minute 4 -> hits exactly 65_536 -> active_upload_minutes = 5 -> hit!
        s.push(make_slice(
            4,
            GatewayId(1),
            DeviceId(10),
            BehaviorScope::Internet,
            doc_client_ip(10),
            40_000,
            doc_remote_ip(0),
            443,
            17,
            Direction::Upload,
            1_000,
            1,
            0,
            false,
        ));
        let o2 = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
        let rec2 = o2
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec2.features.active_upload_minutes, 5);
        assert!(rec2.rules[&BehaviorRuleId::MultiPeerUpload].hit);
    }

    {
        let s6 = build_multi_peer_slices(500, 70_000_000, 0, 35_000_000, 6, 65_536, 0);
        let o6 = evaluate_behavior(window, coverage, budget, config, &s6);
        let rec6 = o6
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        assert_eq!(rec6.features.active_upload_minutes, 6);
        assert!(rec6.rules[&BehaviorRuleId::MultiPeerUpload].hit);
    }
}

#[test]
fn sustained_upload_and_download_exact_boundaries() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    let build_sustained = |is_upload: bool,
                           dir_bytes: u64,
                           other_bytes: u64,
                           active_mins: usize,
                           extra_below_bytes: u64| {
        let mut slices = Vec::new();
        let per_min = dir_bytes / u64::try_from(active_mins).unwrap();
        let rem = dir_bytes % u64::try_from(active_mins).unwrap();
        for m in 0..active_mins {
            let b = per_min + u64::from(u64::try_from(m).unwrap() < rem);
            let (u, d, dir) = if is_upload {
                (b, 0, Direction::Upload)
            } else {
                (0, b, Direction::Download)
            };
            slices.push(make_slice(
                i64::try_from(m).unwrap(),
                GatewayId(1),
                DeviceId(20),
                BehaviorScope::Internet,
                doc_client_ip(20),
                50_000,
                doc_remote_ip(1),
                443,
                6,
                dir,
                5_000,
                u,
                d,
                false,
            ));
        }
        if extra_below_bytes > 0 && active_mins < 10 {
            let (u, d, dir) = if is_upload {
                (extra_below_bytes, 0, Direction::Upload)
            } else {
                (0, extra_below_bytes, Direction::Download)
            };
            slices.push(make_slice(
                i64::try_from(active_mins).unwrap(),
                GatewayId(1),
                DeviceId(20),
                BehaviorScope::Internet,
                doc_client_ip(20),
                50_000,
                doc_remote_ip(1),
                443,
                6,
                dir,
                5_000,
                u,
                d,
                false,
            ));
        }
        if other_bytes > 0 {
            let (u, d, dir) = if is_upload {
                (0, other_bytes, Direction::Download)
            } else {
                (other_bytes, 0, Direction::Upload)
            };
            slices.push(make_slice(
                0,
                GatewayId(1),
                DeviceId(20),
                BehaviorScope::Internet,
                doc_client_ip(20),
                50_000,
                doc_remote_ip(1),
                443,
                6,
                dir,
                5_000,
                u,
                d,
                false,
            ));
        }
        slices
    };

    for is_upload in [true, false] {
        let rule_id = if is_upload {
            BehaviorRuleId::SustainedUpload
        } else {
            BehaviorRuleId::SustainedDownload
        };
        let other_rule = if is_upload {
            BehaviorRuleId::SustainedDownload
        } else {
            BehaviorRuleId::SustainedUpload
        };

        // 1. Directional byte threshold: -1, ==, +1
        for (bytes, expected) in [
            (DEFAULT_SUSTAINED_MIN_BYTES - 1, false),
            (DEFAULT_SUSTAINED_MIN_BYTES, true),
            (DEFAULT_SUSTAINED_MIN_BYTES + 1, true),
        ] {
            let s = build_sustained(is_upload, bytes, 0, 8, 0);
            let o = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s);
            let dev = o
                .records
                .iter()
                .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
                .unwrap();
            assert_eq!(dev.rules[&rule_id].hit, expected);
            assert!(!dev.rules[&other_rule].hit);
        }

        // 2. Active minutes: 7 active + 1 at 65_535 fails; 8 active passes; 9 active passes
        let s_7 = build_sustained(is_upload, 80_000_000, 0, 7, DEFAULT_ACTIVE_MINUTE_BYTES - 1);
        let o_7 = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s_7);
        let dev_7 = o_7
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
            .unwrap();
        assert!(!dev_7.rules[&rule_id].hit);

        for mins in [8, 9] {
            let s_m = build_sustained(is_upload, 80_000_000, 0, mins, 0);
            let o_m = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s_m);
            let dev_m = o_m
                .records
                .iter()
                .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
                .unwrap();
            assert!(dev_m.rules[&rule_id].hit);
        }

        // 3. Directional share: 80M / (80M + 20M) = 80% passes; +1 other byte fails; -1 other byte passes
        for (other, expected) in [(19_999_999, true), (20_000_000, true), (20_000_001, false)] {
            let s_sh = build_sustained(is_upload, 80_000_000, other, 8, 0);
            let o_sh = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &s_sh);
            let dev_sh = o_sh
                .records
                .iter()
                .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
                .unwrap();
            assert_eq!(dev_sh.rules[&rule_id].hit, expected);
        }
    }
}

#[test]
fn zero_denominators_and_u64_max_overflow_safety() {
    let config = BehaviorRuleConfig::default();

    // Zero denominators must safely return false without panics
    let zero_features = BehaviorFeatureSummary::default();
    assert!(!evaluate_multi_peer_upload(&zero_features, &config));
    assert!(!evaluate_sustained_upload(&zero_features, &config));
    assert!(!evaluate_sustained_download(&zero_features, &config));

    // Upload == 0 with non-zero download (tests Top10Denominator::UploadBytes zero denom)
    let upload_zero = BehaviorFeatureSummary {
        download_bytes: 100_000_000,
        distinct_remote_ips: 600,
        ..BehaviorFeatureSummary::default()
    };
    assert!(!evaluate_multi_peer_upload(&upload_zero, &config));

    // Direct u64::MAX values must not overflow u128 cross-multiplication
    let max_features = BehaviorFeatureSummary {
        upload_bytes: u64::MAX,
        download_bytes: u64::MAX,
        active_upload_minutes: 10,
        active_download_minutes: 10,
        distinct_remote_ips: 600,
        distinct_remote_ports: 10,
        unique_sessions: 600,
        bidirectional_peers: 10,
        top10_peer_upload_bytes: 100,
        unknown_bytes: u64::MAX,
    };
    // 50% upload share < 70% and < 80%
    assert!(!evaluate_multi_peer_upload(&max_features, &config));
    assert!(!evaluate_sustained_upload(&max_features, &config));
    assert!(!evaluate_sustained_download(&max_features, &config));

    // Streaming accumulation overflow triggers CounterOverflow + Partial + empty rules
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let slices = vec![
        make_slice(
            0,
            GatewayId(1),
            DeviceId(30),
            BehaviorScope::Internet,
            doc_client_ip(30),
            44_000,
            doc_remote_ip(1),
            443,
            6,
            Direction::Upload,
            100,
            u64::MAX - 10,
            0,
            true,
        ),
        make_slice(
            1,
            GatewayId(1),
            DeviceId(30),
            BehaviorScope::Internet,
            doc_client_ip(30),
            44_000,
            doc_remote_ip(2),
            443,
            6,
            Direction::Upload,
            100,
            25,
            0,
            true,
        ),
    ];
    let out = evaluate_behavior(window, coverage, budget, config, &slices);
    assert_eq!(out.coverage.completeness, BehaviorCompleteness::Partial);
    assert!(
        out.coverage
            .reason_codes
            .contains(&BehaviorReasonCode::CounterOverflow)
    );
    for rec in &out.records {
        assert_eq!(rec.features.upload_bytes, u64::MAX);
        assert_eq!(rec.features.unknown_bytes, u64::MAX);
        assert!(rec.rules.is_empty());
    }
}

#[test]
fn bidirectional_peer_merging_duplicate_slices_and_unspecified_direction() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    let peer_a = doc_remote_ip(1);
    let peer_b = doc_remote_ip(2);
    let peer_c = doc_remote_ip(3);

    let slices = vec![
        // peer_a: Upload session in minute 0 and duplicate slice in minute 1
        make_slice(
            0,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            peer_a,
            443,
            6,
            Direction::Upload,
            1_000,
            100,
            0,
            false,
        ),
        make_slice(
            1,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            peer_a,
            443,
            6,
            Direction::Upload,
            1_000,
            250,
            0,
            true,
        ),
        // peer_a: Separate Download directed session merges with Upload for bidirectional_peers!
        make_slice(
            2,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            peer_a,
            443,
            6,
            Direction::Download,
            1_000,
            0,
            400,
            false,
        ),
        // peer_b: Direction::Unspecified carrying both upload and download bytes -> bidirectional
        make_slice(
            3,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            peer_b,
            80,
            6,
            Direction::Unspecified,
            2_000,
            500,
            600,
            true,
        ),
        // peer_c: Upload only -> NOT bidirectional
        make_slice(
            4,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            peer_c,
            8443,
            6,
            Direction::Upload,
            3_000,
            700,
            0,
            false,
        ),
        // Zero-byte slice on a 4th peer -> MUST NOT count toward peers, ports, or sessions
        make_slice(
            5,
            GatewayId(1),
            DeviceId(40),
            BehaviorScope::Internet,
            doc_client_ip(40),
            12_345,
            doc_remote_ip(99),
            9000,
            6,
            Direction::Upload,
            4_000,
            0,
            0,
            false,
        ),
    ];

    let out = evaluate_behavior(window, coverage, budget, config, &slices);
    assert_eq!(out.records.len(), 2);
    for rec in &out.records {
        assert_eq!(rec.features.upload_bytes, 1_550);
        assert_eq!(rec.features.download_bytes, 1_000);
        assert_eq!(rec.features.unknown_bytes, 1_350);
        assert_eq!(rec.features.distinct_remote_ips, 3);
        assert_eq!(rec.features.distinct_remote_ports, 3);
        assert_eq!(rec.features.unique_sessions, 4);
        assert_eq!(rec.features.bidirectional_peers, 2);
        assert_eq!(rec.features.top10_peer_upload_bytes, 1_550);
    }
}

#[test]
fn top10_tie_break_and_ipv4_mapped_collapse_determinism() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    // Mix IPv4, IPv4-mapped IPv6 (same underlying address as peer 0!), and IPv6
    let mapped_peer0 = CanonicalIp::from("::ffff:192.0.2.1".parse::<IpAddr>().unwrap());
    let plain_peer0 = CanonicalIp::from("192.0.2.1".parse::<IpAddr>().unwrap());
    assert_eq!(mapped_peer0, plain_peer0);

    let mut slices = vec![
        make_slice(
            0,
            GatewayId(1),
            DeviceId(50),
            BehaviorScope::Internet,
            doc_client_ip(50),
            55_000,
            plain_peer0,
            443,
            6,
            Direction::Upload,
            1_000,
            60,
            0,
            false,
        ),
        make_slice(
            1,
            GatewayId(1),
            DeviceId(50),
            BehaviorScope::Internet,
            doc_client_ip(50),
            55_000,
            mapped_peer0,
            443,
            6,
            Direction::Upload,
            1_000,
            60,
            0,
            false,
        ),
    ];

    // Add 10 more distinct peers (5 IPv4 + 5 IPv6) all tied at 100 upload bytes each.
    // Because plain_peer0 + mapped_peer0 collapsed to 120 bytes, the top 10 are 120 + 9*100 = 1020!
    for idx in 1..=5_u32 {
        slices.push(make_slice(
            0,
            GatewayId(1),
            DeviceId(50),
            BehaviorScope::Internet,
            doc_client_ip(50),
            55_000,
            CanonicalIp::from(IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                100,
                u8::try_from(idx).unwrap(),
            ))),
            443,
            6,
            Direction::Upload,
            2_000,
            100,
            0,
            false,
        ));
        slices.push(make_slice(
            0,
            GatewayId(1),
            DeviceId(50),
            BehaviorScope::Internet,
            doc_client_ip(50),
            55_000,
            CanonicalIp::from(IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0,
                0,
                0,
                0,
                0,
                u16::try_from(idx).unwrap(),
            ))),
            443,
            6,
            Direction::Upload,
            3_000,
            100,
            0,
            false,
        ));
    }

    let baseline = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &slices);
    let baseline_jsonl = encode_jsonl(&baseline.records).unwrap();
    for rec in &baseline.records {
        assert_eq!(rec.features.distinct_remote_ips, 11);
        assert_eq!(rec.features.upload_bytes, 1_120);
        assert_eq!(rec.features.top10_peer_upload_bytes, 1_020);
    }

    // Verify canonical IP ordering invariant: IPv4 < IPv6 and numeric octet order
    let v4_low = CanonicalIp::from("192.0.2.2".parse::<IpAddr>().unwrap());
    let v4_high = CanonicalIp::from("192.0.2.10".parse::<IpAddr>().unwrap());
    let v6 = CanonicalIp::from("2001:db8::1".parse::<IpAddr>().unwrap());
    assert!(v4_low < v4_high);
    assert!(v4_high < v6);

    for seed in [7_u64, 99, 2026] {
        let mut shuffled = slices.clone();
        shuffle_deterministic(&mut shuffled, seed);
        let out = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &shuffled);
        assert_eq!(encode_jsonl(&out.records).unwrap(), baseline_jsonl);
    }
}

#[test]
fn non_internet_scopes_and_out_of_window_excluded_with_zero_diff_ledger() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    let mut slices = Vec::new();
    for scope in [
        BehaviorScope::Internal,
        BehaviorScope::Tunnel,
        BehaviorScope::Unknown,
        BehaviorScope::Unspecified,
    ] {
        for m in 0..10 {
            slices.push(make_slice(
                m,
                GatewayId(1),
                DeviceId(60),
                scope,
                doc_client_ip(60),
                60_000,
                doc_remote_ip(u32::try_from(m).unwrap()),
                443,
                6,
                Direction::Upload,
                1_000,
                10_000_000,
                0,
                false,
            ));
        }
    }
    // Out-of-window Internet slices: 1 minute before from_ms, at to_ms, and unaligned minute
    slices.push(make_slice(
        -1,
        GatewayId(1),
        DeviceId(60),
        BehaviorScope::Internet,
        doc_client_ip(60),
        60_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        1_000,
        80_000_000,
        0,
        false,
    ));
    slices.push(make_slice(
        10,
        GatewayId(1),
        DeviceId(60),
        BehaviorScope::Internet,
        doc_client_ip(60),
        60_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        1_000,
        80_000_000,
        0,
        false,
    ));
    let mut unaligned = make_slice(
        0,
        GatewayId(1),
        DeviceId(60),
        BehaviorScope::Internet,
        doc_client_ip(60),
        60_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        1_000,
        80_000_000,
        0,
        false,
    );
    unaligned.window_minute_ms += 1;
    slices.push(unaligned);

    let out = evaluate_behavior(window, coverage, budget, config, &slices);
    assert!(out.records.is_empty());
    assert_eq!(out.coverage.completeness, BehaviorCompleteness::Complete);

    let ledger = summarize_ledger(window, &slices);
    assert!(!ledger.counter_overflow);
    assert_eq!(
        ledger.totals[&BehaviorLedgerKey {
            gateway_id: GatewayId(1),
            device_id: DeviceId(60),
            scope: BehaviorScope::Internal,
            window_minute_ms: BASE_MS,
        }],
        BehaviorLedgerTotals {
            upload_bytes: 10_000_000,
            download_bytes: 0,
            unknown_bytes: 0,
        }
    );
    assert!(
        !ledger
            .totals
            .keys()
            .any(|k| k.scope == BehaviorScope::Internet)
    );
}

#[test]
fn cross_gateway_isolation_unidentified_device_and_port_zero() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let config = BehaviorRuleConfig::default();

    let mut slices = Vec::new();
    for m in 0..8 {
        // Gateway 1: DeviceId::UNIDENTIFIED, client_port == 0, sustained upload (80M)
        slices.push(make_slice(
            m,
            GatewayId(1),
            DeviceId::UNIDENTIFIED,
            BehaviorScope::Internet,
            doc_client_ip(1),
            0,
            doc_remote_ip(1),
            0,
            6,
            Direction::Upload,
            1_000,
            10_000_000,
            0,
            false,
        ));
        // Gateway 2: same DeviceId::UNIDENTIFIED, same IP, same port 0, low upload (1M)
        slices.push(make_slice(
            m,
            GatewayId(2),
            DeviceId::UNIDENTIFIED,
            BehaviorScope::Internet,
            doc_client_ip(1),
            0,
            doc_remote_ip(1),
            0,
            6,
            Direction::Upload,
            1_000,
            125_000,
            0,
            false,
        ));
    }

    let out = evaluate_behavior(window, coverage, budget, config, &slices);
    assert_eq!(out.records.len(), 4);

    let gw1_dev = out
        .records
        .iter()
        .find(|r| {
            r.group
                == BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: GatewayId(1),
                    device_id: DeviceId::UNIDENTIFIED,
                    scope: BehaviorScope::Internet,
                })
        })
        .unwrap();
    let gw2_dev = out
        .records
        .iter()
        .find(|r| {
            r.group
                == BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: GatewayId(2),
                    device_id: DeviceId::UNIDENTIFIED,
                    scope: BehaviorScope::Internet,
                })
        })
        .unwrap();
    assert_eq!(gw1_dev.features.upload_bytes, 80_000_000);
    assert!(gw1_dev.rules.is_empty());
    assert_eq!(gw2_dev.features.upload_bytes, 1_000_000);
    assert!(gw2_dev.rules.is_empty());

    let gw1_port = out
        .records
        .iter()
        .find(|r| {
            r.group
                == BehaviorGroupKey::Port(PortGroupKey {
                    gateway_id: GatewayId(1),
                    device_id: DeviceId::UNIDENTIFIED,
                    client_ip: doc_client_ip(1),
                    protocol: 6,
                    client_port: 0,
                    scope: BehaviorScope::Internet,
                })
        })
        .unwrap();
    assert_eq!(gw1_port.features.upload_bytes, 80_000_000);
    assert!(gw1_port.rules.is_empty());

    // Two unrelated unidentified clients on the same gateway contributing 40 MB across
    // 4 disjoint minutes each must NOT combine into a spurious SustainedUpload hit,
    // while their ledger totals reconcile with 0 diff.
    let mut two_unidentified = Vec::new();
    for m in 0..4 {
        two_unidentified.push(make_slice(
            m,
            GatewayId(1),
            DeviceId::UNIDENTIFIED,
            BehaviorScope::Internet,
            doc_client_ip(10),
            12_000,
            doc_remote_ip(1),
            443,
            6,
            Direction::Upload,
            1_000,
            10_000_000,
            0,
            false,
        ));
    }
    for m in 4..8 {
        two_unidentified.push(make_slice(
            m,
            GatewayId(1),
            DeviceId::UNIDENTIFIED,
            BehaviorScope::Internet,
            doc_client_ip(11),
            12_001,
            doc_remote_ip(2),
            443,
            6,
            Direction::Upload,
            1_000,
            10_000_000,
            0,
            false,
        ));
    }
    let out_two = evaluate_behavior(
        window,
        complete_coverage(window),
        BehaviorBudget::default(),
        BehaviorRuleConfig::default(),
        &two_unidentified,
    );
    let combined_unid = out_two
        .records
        .iter()
        .find(|r| {
            r.group
                == BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: GatewayId(1),
                    device_id: DeviceId::UNIDENTIFIED,
                    scope: BehaviorScope::Internet,
                })
        })
        .unwrap();
    assert_eq!(combined_unid.features.upload_bytes, 80_000_000);
    assert_eq!(combined_unid.features.active_upload_minutes, 8);
    assert!(combined_unid.rules.is_empty());
    let two_ledger = summarize_ledger(window, &two_unidentified);
    let two_ledger_upload: u64 = two_ledger.totals.values().map(|v| v.upload_bytes).sum();
    assert_eq!(two_ledger_upload, 80_000_000);

    // Ledger reconciliation for Internet scope matches DeviceGroupKey sums with 0 diff
    let ledger = summarize_ledger(window, &slices);
    for gw in [GatewayId(1), GatewayId(2)] {
        let ledger_upload: u64 = ledger
            .totals
            .iter()
            .filter(|(k, _)| k.gateway_id == gw && k.scope == BehaviorScope::Internet)
            .map(|(_, v)| v.upload_bytes)
            .sum();
        let group_upload: u64 = out
            .records
            .iter()
            .filter(|r| matches!(r.group, BehaviorGroupKey::Device(d) if d.gateway_id == gw))
            .map(|r| r.features.upload_bytes)
            .sum();
        assert_eq!(ledger_upload, group_upload);
    }
}

#[test]
fn candidate_prefilter_mathematical_necessity() {
    let config = BehaviorRuleConfig::default();

    assert!(!is_device_candidate_for_rule(
        BehaviorRuleId::MultiPeerUpload,
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES - 1,
        1_000_000_000,
        &config
    ));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::MultiPeerUpload,
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
        0,
        &config
    ));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::MultiPeerUpload,
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES + 1,
        0,
        &config
    ));

    assert!(!is_device_candidate_for_rule(
        BehaviorRuleId::SustainedUpload,
        DEFAULT_SUSTAINED_MIN_BYTES - 1,
        1_000_000_000,
        &config
    ));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::SustainedUpload,
        DEFAULT_SUSTAINED_MIN_BYTES,
        0,
        &config
    ));

    assert!(!is_device_candidate_for_rule(
        BehaviorRuleId::SustainedDownload,
        1_000_000_000,
        DEFAULT_SUSTAINED_MIN_BYTES - 1,
        &config
    ));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::SustainedDownload,
        0,
        DEFAULT_SUSTAINED_MIN_BYTES,
        &config
    ));

    assert!(!is_device_any_rule_candidate(
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES - 1,
        DEFAULT_SUSTAINED_MIN_BYTES - 1,
        &config
    ));
    assert!(is_device_any_rule_candidate(
        DEFAULT_MULTI_PEER_MIN_UPLOAD_BYTES,
        0,
        &config
    ));
    assert!(is_device_any_rule_candidate(
        0,
        DEFAULT_SUSTAINED_MIN_BYTES,
        &config
    ));
}

#[test]
fn budget_truncation_and_incomplete_coverage_clear_rules() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let config = BehaviorRuleConfig::default();
    let slices = build_multi_peer_slices(500, 70_000_000, 0, 35_000_000, 5, 65_536, 0);

    // 1. max_groups = 1 (allows Device group, rejects Port group) -> Partial + BudgetGroupsExceeded + empty rules
    let budget_groups = BehaviorBudget {
        max_groups: 1,
        ..BehaviorBudget::default()
    };
    let out_groups = evaluate_behavior(
        window,
        coverage.clone(),
        budget_groups,
        config.clone(),
        &slices,
    );
    assert_eq!(out_groups.groups_tracked, 1);
    assert_eq!(
        out_groups.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(out_groups.coverage.scan_partial);
    assert!(
        out_groups
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetGroupsExceeded)
    );
    for rec in &out_groups.records {
        assert!(rec.rules.is_empty());
    }

    // 2. max_peers = 10 (counts across Device + Port groups) -> Partial + BudgetPeersExceeded + empty rules
    let budget_peers = BehaviorBudget {
        max_peers: 10,
        ..BehaviorBudget::default()
    };
    let out_peers = evaluate_behavior(
        window,
        coverage.clone(),
        budget_peers,
        config.clone(),
        &slices,
    );
    assert_eq!(out_peers.peer_entries_tracked, 10);
    assert_eq!(
        out_peers.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(
        out_peers
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetPeersExceeded)
    );
    for rec in &out_peers.records {
        assert!(rec.rules.is_empty());
    }

    // 3. max_memory_bytes = 1024 -> Partial + BudgetMemoryExceeded + empty rules
    let budget_mem = BehaviorBudget {
        max_memory_bytes: 1_024,
        ..BehaviorBudget::default()
    };
    let out_mem = evaluate_behavior(
        window,
        coverage.clone(),
        budget_mem,
        config.clone(),
        &slices,
    );
    assert!(out_mem.estimated_memory_bytes <= 1_024);
    assert_eq!(out_mem.coverage.completeness, BehaviorCompleteness::Partial);
    assert!(
        out_mem
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetMemoryExceeded)
    );
    for rec in &out_mem.records {
        assert!(rec.rules.is_empty());
    }

    // 4. max_rows = 10 -> Partial + BudgetRowsExceeded + empty rules
    let budget_rows = BehaviorBudget {
        max_rows: 10,
        ..BehaviorBudget::default()
    };
    let out_rows = evaluate_behavior(
        window,
        coverage.clone(),
        budget_rows,
        config.clone(),
        &slices,
    );
    assert_eq!(
        out_rows.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(
        out_rows
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetRowsExceeded)
    );
    for rec in &out_rows.records {
        assert!(rec.rules.is_empty());
    }

    // 5. Incomplete base coverage (e.g. DetailLossOverlap) -> rules must stay empty
    let mut partial_cov = coverage.clone();
    partial_cov.completeness = BehaviorCompleteness::Partial;
    partial_cov.detail_loss = BehaviorDetailLoss {
        known: true,
        rows: 1,
        bytes: 128,
        first_ms: Some(BASE_MS),
        last_ms: Some(BASE_MS + 1),
        since_ms: Some(BASE_MS),
        overlaps_window: true,
    };
    partial_cov.reason_codes = BTreeSet::from([BehaviorReasonCode::DetailLossOverlap]);
    let out_partial = evaluate_behavior(
        window,
        partial_cov,
        BehaviorBudget::default(),
        config.clone(),
        &slices,
    );
    for rec in &out_partial.records {
        assert!(rec.rules.is_empty());
    }

    // 6. 5-minute window: standard config leaves rules empty; required_window_ms: None evaluates
    let w5 = BehaviorWindow::new(BASE_MS, BASE_MS + 5 * MINUTE_MS).unwrap();
    let cov5 = complete_coverage(w5);
    let out_5_default = evaluate_behavior(
        w5,
        cov5.clone(),
        BehaviorBudget::default(),
        config.clone(),
        &slices,
    );
    for rec in &out_5_default.records {
        assert!(rec.rules.is_empty());
    }
    let config_any_win = BehaviorRuleConfig {
        required_window_ms: None,
        ..config
    };
    let out_5_flex =
        evaluate_behavior(w5, cov5, BehaviorBudget::default(), config_any_win, &slices);
    let port_5 = out_5_flex
        .records
        .iter()
        .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
        .unwrap();
    assert!(port_5.rules[&BehaviorRuleId::MultiPeerUpload].hit);
}

#[test]
fn sensitivity_matrix_diverges_on_borderline_inputs() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let budget = BehaviorBudget::default();
    let configs = default_sensitivity_configs();

    // Borderline Case A:
    //   500 peers, 68_000_000 upload, 20_000_000 download (upload share = 77.27% >= 70%),
    //   top10 = 36_000_000 (36M / 68M = 52.9% > 50% -> misses UploadBytes denom;
    //                       36M / 88M = 40.9% <= 50% -> hits TotalBytes denom!),
    //   and 5 active minutes of 100_000 B/min each? Wait: if 5 minutes have ~100_000 B/min
    //   and 1 minute has the remaining ~67.5M, then:
    //   - `tb-v1` (64 KiB/min, UploadBytes denom): active_minutes=6>=5, fails top10 (52.9% > 50%) -> MISS
    //   - `tb-v1-top10-total` (64 KiB/min, TotalBytes denom): active_minutes=6>=5, passes top10 (40.9% <= 50%) -> HIT!
    let mut slices_top10 = Vec::new();
    // Spread 490 peers: 490 * 65_306 = 31_999_940? Let's make 490 peers with 65_306 (~32M),
    // and top10 peers with 3_600_000 each (total 36M). Total upload = 31_999_940 + 36_000_000 = 67_999_940!
    for idx in 0..10_u32 {
        slices_top10.push(make_slice(
            i64::from(idx % 5),
            GatewayId(1),
            DeviceId(70),
            BehaviorScope::Internet,
            doc_client_ip(70),
            41_000,
            doc_remote_ip(idx),
            443,
            17,
            Direction::Upload,
            1_000,
            3_600_000,
            0,
            false,
        ));
    }
    for idx in 10..500_u32 {
        slices_top10.push(make_slice(
            i64::from(idx % 5),
            GatewayId(1),
            DeviceId(70),
            BehaviorScope::Internet,
            doc_client_ip(70),
            41_000,
            doc_remote_ip(idx),
            443,
            17,
            Direction::Upload,
            1_000,
            65_306,
            0,
            false,
        ));
    }
    slices_top10.push(make_slice(
        0,
        GatewayId(1),
        DeviceId(70),
        BehaviorScope::Internet,
        doc_client_ip(70),
        41_000,
        doc_remote_ip(0),
        443,
        17,
        Direction::Download,
        1_000,
        0,
        20_000_000,
        false,
    ));

    let matrix_a = evaluate_sensitivity_matrix(window, &coverage, budget, &configs, &slices_top10);
    assert_eq!(matrix_a.len(), 4);
    let port_hit = |version: &str| -> bool {
        let eval = matrix_a.iter().find(|e| e.rule_version == version).unwrap();
        let port = eval
            .output
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        port.rules[&BehaviorRuleId::MultiPeerUpload].hit
    };
    assert!(!port_hit("tb-v1"));
    assert!(!port_hit("tb-v1-active-gt0"));
    assert!(!port_hit("tb-v1-active-high"));
    assert!(port_hit("tb-v1-top10-total"));

    // Borderline Case B: SustainedUpload with 1 big minute (79_700_000) + 7 small minutes (40_000 each):
    //   Total upload = 79_980_000 (>= 75M), 8 positive minutes, only 1 >= 64 KiB, only 1 >= 750_000!
    //   - `tb-v1-active-gt0`: active_upload_minutes = 8 -> HIT!
    //   - `tb-v1` (64 KiB): active_upload_minutes = 1 -> MISS
    //   - `tb-v1-active-high` (750_000): active_upload_minutes = 1 -> MISS
    let mut slices_sustained = vec![make_slice(
        0,
        GatewayId(1),
        DeviceId(71),
        BehaviorScope::Internet,
        doc_client_ip(71),
        52_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        1_000,
        79_700_000,
        0,
        false,
    )];
    for m in 1..8_i64 {
        slices_sustained.push(make_slice(
            m,
            GatewayId(1),
            DeviceId(71),
            BehaviorScope::Internet,
            doc_client_ip(71),
            52_000,
            doc_remote_ip(1),
            443,
            6,
            Direction::Upload,
            1_000,
            40_000,
            0,
            false,
        ));
    }

    let matrix_b =
        evaluate_sensitivity_matrix(window, &coverage, budget, &configs, &slices_sustained);
    let dev_hit = |version: &str| -> bool {
        let eval = matrix_b.iter().find(|e| e.rule_version == version).unwrap();
        let dev = eval
            .output
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Device(_)))
            .unwrap();
        dev.rules[&BehaviorRuleId::SustainedUpload].hit
    };
    assert!(!dev_hit("tb-v1"));
    assert!(dev_hit("tb-v1-active-gt0"));
    assert!(!dev_hit("tb-v1-active-high"));
    assert!(!dev_hit("tb-v1-top10-total"));

    // Borderline Case C: MultiPeerUpload with 4 high minutes + 1 minute of 100_000 B (passes 64 KiB, fails 256 KiB)
    let mut slices_mp_high = build_multi_peer_slices(500, 70_000_000, 0, 30_000_000, 4, 65_536, 0);
    slices_mp_high.push(make_slice(
        4,
        GatewayId(1),
        DeviceId(10),
        BehaviorScope::Internet,
        doc_client_ip(10),
        40_000,
        doc_remote_ip(0),
        443,
        17,
        Direction::Upload,
        1_000,
        100_000,
        0,
        false,
    ));
    let matrix_c =
        evaluate_sensitivity_matrix(window, &coverage, budget, &configs, &slices_mp_high);
    let port_hit_c = |version: &str| -> bool {
        let eval = matrix_c.iter().find(|e| e.rule_version == version).unwrap();
        let port = eval
            .output
            .records
            .iter()
            .find(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .unwrap();
        port.rules[&BehaviorRuleId::MultiPeerUpload].hit
    };
    assert!(port_hit_c("tb-v1"));
    assert!(port_hit_c("tb-v1-active-gt0"));
    assert!(!port_hit_c("tb-v1-active-high"));
    assert!(port_hit_c("tb-v1-top10-total"));
}

#[test]
fn incomplete_coverage_and_mismatched_windows_suppress_verdicts() {
    let window = std_window();
    let config = BehaviorRuleConfig::default();
    let slices = build_multi_peer_slices(500, 70_000_000, 0, 30_000_000, 5, 65_536, 0);

    // 1. detail_loss.known == false -> HistoryUnconfirmed + Partial + empty rules
    let mut unknown_loss = complete_coverage(window);
    unknown_loss.detail_loss.known = false;
    let out_unknown = evaluate_behavior(
        window,
        unknown_loss,
        BehaviorBudget::default(),
        config.clone(),
        &slices,
    );
    assert_eq!(
        out_unknown.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(out_unknown.coverage.history_unconfirmed);
    assert!(
        out_unknown
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::HistoryUnconfirmed)
    );
    assert!(!out_unknown.records.is_empty());
    for rec in &out_unknown.records {
        assert!(rec.rules.is_empty());
    }

    // 2. detail_loss.since_ms > effective_from_ms -> HistoryUnconfirmed + Partial + empty rules
    let mut late_since = complete_coverage(window);
    late_since.detail_loss.since_ms = Some(window.from_ms() + 1);
    let out_late = evaluate_behavior(
        window,
        late_since,
        BehaviorBudget::default(),
        config.clone(),
        &slices,
    );
    assert_eq!(
        out_late.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    assert!(
        out_late
            .coverage
            .reason_codes
            .contains(&BehaviorReasonCode::HistoryUnconfirmed)
    );
    for rec in &out_late.records {
        assert!(rec.rules.is_empty());
    }

    // 3. Mismatched effective window bounds -> Partial + empty rules
    let mut mismatched = complete_coverage(window);
    mismatched.effective_from_ms = window.from_ms() + MINUTE_MS;
    let out_mismatch = evaluate_behavior(
        window,
        mismatched,
        BehaviorBudget::default(),
        config.clone(),
        &slices,
    );
    assert_eq!(
        out_mismatch.coverage.completeness,
        BehaviorCompleteness::Partial
    );
    for rec in &out_mismatch.records {
        assert!(rec.rules.is_empty());
    }

    // 4. Direct evaluate_rules_for_group rejects non-Internet scope & unidentified devices
    let complete = complete_coverage(window);
    let qualifying = BehaviorFeatureSummary {
        upload_bytes: 80_000_000,
        download_bytes: 0,
        active_upload_minutes: 8,
        active_download_minutes: 0,
        distinct_remote_ips: 500,
        distinct_remote_ports: 1,
        unique_sessions: 500,
        bidirectional_peers: 0,
        top10_peer_upload_bytes: 10_000_000,
        unknown_bytes: 0,
    };
    let non_internet = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(10),
        scope: BehaviorScope::Internal,
    });
    assert!(
        evaluate_rules_for_group(window, &complete, non_internet, &qualifying, &config).is_empty()
    );
    let unidentified = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId::UNIDENTIFIED,
        scope: BehaviorScope::Internet,
    });
    assert!(
        evaluate_rules_for_group(window, &complete, unidentified, &qualifying, &config).is_empty()
    );

    // 5. Zero-denominator branches with relaxed prerequisites
    let relaxed = BehaviorRuleConfig {
        multi_peer_min_remote_ips: 0,
        multi_peer_min_upload_bytes: 0,
        multi_peer_min_active_minutes: 0,
        sustained_min_bytes: 0,
        sustained_min_active_minutes: 0,
        ..config
    };
    let zero_features = BehaviorFeatureSummary::default();
    assert!(!evaluate_multi_peer_upload(&zero_features, &relaxed));
    assert!(!evaluate_sustained_upload(&zero_features, &relaxed));
    assert!(!evaluate_sustained_download(&zero_features, &relaxed));
}

#[test]
fn bounded_iterator_consumption_and_order_independent_truncation() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let config = BehaviorRuleConfig::default();

    let mut slices = Vec::new();
    for dev in 1..=6_u32 {
        slices.push(make_slice(
            0,
            GatewayId(1),
            DeviceId(u64::from(dev)),
            BehaviorScope::Internet,
            doc_client_ip(u8::try_from(dev).unwrap()),
            40_000 + u16::try_from(dev).unwrap(),
            doc_remote_ip(dev),
            443,
            17,
            Direction::Upload,
            1_000,
            200_000,
            0,
            false,
        ));
    }

    // Iterator that panics if advanced past max_rows + 1 (overflow probe).
    let max_rows = 2_u64;
    let bounded_iter = slices.iter().enumerate().map(|(idx, item)| {
        assert!(
            (idx as u64) <= max_rows,
            "iterator advanced past max_rows + 1 at index {idx}"
        );
        item
    });
    let row_budget = BehaviorBudget {
        max_rows,
        ..BehaviorBudget::default()
    };
    let out = evaluate_behavior(
        window,
        coverage.clone(),
        row_budget,
        config.clone(),
        bounded_iter,
    );
    assert_eq!(out.rows_examined, max_rows + 1);
    assert!(out.records.is_empty());
    assert!(
        out.coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetRowsExceeded)
    );

    // Same bounded-consumption guarantee for evaluate_sensitivity_matrix.
    let configs = default_sensitivity_configs();
    let bounded_matrix_iter = slices.iter().enumerate().map(|(idx, item)| {
        assert!(
            (idx as u64) <= max_rows,
            "sensitivity iterator advanced past max_rows + 1 at index {idx}"
        );
        item
    });
    let matrix =
        evaluate_sensitivity_matrix(window, &coverage, row_budget, &configs, bounded_matrix_iter);
    assert_eq!(matrix.len(), configs.len());
    for eval in &matrix {
        assert!(eval.output.records.is_empty());
        assert!(
            eval.output
                .coverage
                .reason_codes
                .contains(&BehaviorReasonCode::BudgetRowsExceeded)
        );
    }

    // Order independence under each budget truncation (forward vs reversed vs shuffled).
    let mut reversed = slices.clone();
    reversed.reverse();
    let mut shuffled = slices.clone();
    shuffle_deterministic(&mut shuffled, 0xA11C_E55E_1234_5678);

    for budget in [
        BehaviorBudget {
            max_rows: 1,
            ..BehaviorBudget::default()
        },
        BehaviorBudget {
            max_groups: 2,
            ..BehaviorBudget::default()
        },
        BehaviorBudget {
            max_peers: 2,
            ..BehaviorBudget::default()
        },
        BehaviorBudget {
            max_memory_bytes: 512,
            ..BehaviorBudget::default()
        },
    ] {
        let out_fwd = evaluate_behavior(window, coverage.clone(), budget, config.clone(), &slices);
        let out_rev =
            evaluate_behavior(window, coverage.clone(), budget, config.clone(), &reversed);
        let out_shuf =
            evaluate_behavior(window, coverage.clone(), budget, config.clone(), &shuffled);
        assert_eq!(
            encode_jsonl(&out_fwd.records).unwrap(),
            encode_jsonl(&out_rev.records).unwrap()
        );
        assert_eq!(
            encode_jsonl(&out_fwd.records).unwrap(),
            encode_jsonl(&out_shuf.records).unwrap()
        );
        assert_eq!(out_fwd.coverage, out_rev.coverage);
        assert_eq!(out_fwd.coverage, out_shuf.coverage);
        assert!(out_fwd.records.is_empty());
    }
}

#[test]
fn finalization_memory_accounting_enforces_budget_with_large_rule_version() {
    let window = std_window();
    let coverage = complete_coverage(window);
    let slices = vec![make_slice(
        0,
        GatewayId(1),
        DeviceId(20),
        BehaviorScope::Internet,
        doc_client_ip(20),
        45_000,
        doc_remote_ip(1),
        443,
        6,
        Direction::Upload,
        1_000,
        100_000,
        0,
        false,
    )];

    // Enough memory for accumulating 2 groups + 1 peer, but NOT for emitting records with
    // a 4 KiB rule_version string cloned across emitted rule verdicts.
    let large_version_config = BehaviorRuleConfig {
        rule_version: "v".repeat(4_096),
        ..BehaviorRuleConfig::default()
    };
    let tight_budget = BehaviorBudget {
        max_memory_bytes: 2_048,
        ..BehaviorBudget::default()
    };
    let out = evaluate_behavior(
        window,
        coverage,
        tight_budget,
        large_version_config,
        &slices,
    );
    assert_eq!(out.coverage.completeness, BehaviorCompleteness::Partial);
    assert!(
        out.coverage
            .reason_codes
            .contains(&BehaviorReasonCode::BudgetMemoryExceeded)
    );
    assert!(out.records.is_empty());
    assert!(out.estimated_memory_bytes <= tight_budget.max_memory_bytes);
}

#[test]
fn sustained_bidirectional_boundaries_and_tb_v1_vs_tb_v2() {
    let v1 = BehaviorRuleConfig::default();
    let v2 = BehaviorRuleConfig::tb_v2();
    assert_eq!(v1.rule_version, DEFAULT_RULE_VERSION);
    assert!(!v1.enable_sustained_bidirectional);
    assert_eq!(v2.rule_version, TB_V2_RULE_VERSION);
    assert!(v2.enable_sustained_bidirectional);

    let base = BehaviorFeatureSummary {
        upload_bytes: DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES,
        download_bytes: DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES,
        active_upload_minutes: DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES,
        active_download_minutes: DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES,
        ..BehaviorFeatureSummary::default()
    };
    assert!(evaluate_sustained_bidirectional(&base, &v2));

    // Exact boundary misses on upload bytes, download bytes, upload minutes, download minutes.
    assert!(!evaluate_sustained_bidirectional(
        &BehaviorFeatureSummary {
            upload_bytes: DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES - 1,
            ..base
        },
        &v2
    ));
    assert!(!evaluate_sustained_bidirectional(
        &BehaviorFeatureSummary {
            download_bytes: DEFAULT_BIDIRECTIONAL_MIN_DIRECTION_BYTES - 1,
            ..base
        },
        &v2
    ));
    assert!(!evaluate_sustained_bidirectional(
        &BehaviorFeatureSummary {
            active_upload_minutes: DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES - 1,
            ..base
        },
        &v2
    ));
    assert!(!evaluate_sustained_bidirectional(
        &BehaviorFeatureSummary {
            active_download_minutes: DEFAULT_BIDIRECTIONAL_MIN_ACTIVE_MINUTES - 1,
            ..base
        },
        &v2
    ));

    // In evaluate_rules_for_group, tb-v1 omits SustainedBidirectional while tb-v2 emits it.
    let window = std_window();
    let coverage = complete_coverage(window);
    let device_group = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(9),
        scope: BehaviorScope::Internet,
    });
    let v1_verdicts = evaluate_rules_for_group(window, &coverage, device_group, &base, &v1);
    assert!(!v1_verdicts.contains_key(&BehaviorRuleId::SustainedBidirectional));
    assert!(!v1_verdicts[&BehaviorRuleId::SustainedUpload].hit);
    assert!(!v1_verdicts[&BehaviorRuleId::SustainedDownload].hit);

    let v2_verdicts = evaluate_rules_for_group(window, &coverage, device_group, &base, &v2);
    assert_eq!(v2_verdicts.len(), 4);
    assert!(v2_verdicts[&BehaviorRuleId::SustainedBidirectional].hit);
    assert_eq!(
        v2_verdicts[&BehaviorRuleId::SustainedBidirectional].rule_version,
        TB_V2_RULE_VERSION
    );
    assert!(!v2_verdicts[&BehaviorRuleId::SustainedUpload].hit);
    assert!(!v2_verdicts[&BehaviorRuleId::SustainedDownload].hit);
}

#[test]
fn device_multi_peer_upload_boundaries_and_cross_port_detection() {
    let v2 = BehaviorRuleConfig::tb_v2();
    let base = BehaviorFeatureSummary {
        distinct_remote_ips: DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS,
        upload_bytes: DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES,
        download_bytes: (DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES * 40) / 60,
        active_upload_minutes: DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES,
        top10_peer_upload_bytes: DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES / 2,
        ..BehaviorFeatureSummary::default()
    };
    assert!(evaluate_device_multi_peer_upload(&base, &v2));

    // Exact boundary misses.
    assert!(!evaluate_device_multi_peer_upload(
        &BehaviorFeatureSummary {
            distinct_remote_ips: DEFAULT_DEVICE_MULTI_PEER_MIN_REMOTE_IPS - 1,
            ..base
        },
        &v2
    ));
    assert!(!evaluate_device_multi_peer_upload(
        &BehaviorFeatureSummary {
            upload_bytes: DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES - 1,
            ..base
        },
        &v2
    ));
    assert!(!evaluate_device_multi_peer_upload(
        &BehaviorFeatureSummary {
            active_upload_minutes: DEFAULT_DEVICE_MULTI_PEER_MIN_ACTIVE_MINUTES - 1,
            ..base
        },
        &v2
    ));
    // Upload share drops just below 60% (upload * 100 < total * 60).
    assert!(!evaluate_device_multi_peer_upload(
        &BehaviorFeatureSummary {
            download_bytes: base.download_bytes + 1_000,
            ..base
        },
        &v2
    ));
    // Top-10 concentration rises just above 50%.
    assert!(!evaluate_device_multi_peer_upload(
        &BehaviorFeatureSummary {
            top10_peer_upload_bytes: (DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES / 2) + 1,
            ..base
        },
        &v2
    ));

    // End-to-end cross-port scenario: 220 remote peers spread across 220 distinct ephemeral
    // local ports (~330 KiB per port, 72.6 MiB total upload across 6 minutes).
    // No single port can match port-level MultiPeerUpload, yet device-level DeviceMultiPeerUpload hits.
    let window = std_window();
    let coverage = complete_coverage(window);
    let gw = GatewayId(1);
    let dev = DeviceId(33);
    let client = doc_client_ip(33);
    let mut slices = Vec::with_capacity(221);
    for idx in 0..220_u32 {
        slices.push(make_slice(
            i64::from(idx % 6),
            gw,
            dev,
            BehaviorScope::Internet,
            client,
            u16::try_from(30_000 + idx).unwrap(),
            doc_remote_ip(idx),
            443,
            17,
            Direction::Upload,
            1_000 + u64::from(idx),
            330_000,
            0,
            false,
        ));
    }
    slices.push(make_slice(
        0,
        gw,
        dev,
        BehaviorScope::Internet,
        client,
        30_000,
        doc_remote_ip(0),
        443,
        17,
        Direction::Download,
        1_000,
        10_000_000,
        10_000_000,
        false,
    ));

    let out = evaluate_behavior(window, coverage, BehaviorBudget::default(), v2, &slices);
    assert_eq!(out.coverage.completeness, BehaviorCompleteness::Complete);
    let device_rec = out
        .records
        .iter()
        .find(|r| matches!(r.group, BehaviorGroupKey::Device(d) if d.device_id == dev))
        .expect("device record present");
    assert!(device_rec.rules[&BehaviorRuleId::DeviceMultiPeerUpload].hit);
    assert!(
        !out.records
            .iter()
            .filter(|r| matches!(r.group, BehaviorGroupKey::Port(_)))
            .any(|r| r.rules[&BehaviorRuleId::MultiPeerUpload].hit),
        "no single ephemeral port should hit port-level MultiPeerUpload"
    );
}

#[test]
fn tb_v2_pre_filter_and_legacy_json_compatibility() {
    let v1 = BehaviorRuleConfig::default();
    let v2 = BehaviorRuleConfig::tb_v2();

    // 50 MB up + 50 MB down: below tb-v1 floors (64 MiB / 100 MB), but a tb-v2 bidirectional candidate.
    assert!(!is_device_any_rule_candidate(50_000_000, 50_000_000, &v1));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::SustainedBidirectional,
        50_000_000,
        50_000_000,
        &v2
    ));
    assert!(is_device_any_rule_candidate(50_000_000, 50_000_000, &v2));

    // DeviceMultiPeerUpload pre-filter respects enable toggle.
    assert!(!is_device_candidate_for_rule(
        BehaviorRuleId::DeviceMultiPeerUpload,
        DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES,
        0,
        &v1
    ));
    assert!(is_device_candidate_for_rule(
        BehaviorRuleId::DeviceMultiPeerUpload,
        DEFAULT_DEVICE_MULTI_PEER_MIN_UPLOAD_BYTES,
        0,
        &v2
    ));

    // Legacy tb-v1 config JSON without tb-v2 fields deserializes cleanly with tb-v2 rules disabled.
    let legacy_json = serde_json::json!({
        "rule_version": "tb-v1",
        "required_window_ms": 600_000,
        "multi_peer_min_remote_ips": 500,
        "multi_peer_min_upload_bytes": 67_108_864,
        "multi_peer_min_upload_pct": 70,
        "multi_peer_max_top10_pct": 50,
        "multi_peer_top10_denominator": "upload_bytes",
        "multi_peer_min_active_minutes": 5,
        "multi_peer_active_minute_threshold": { "at_least_bytes": 65_536 },
        "sustained_min_bytes": 75_000_000,
        "sustained_min_active_minutes": 8,
        "sustained_active_minute_threshold": { "at_least_bytes": 65_536 },
        "sustained_min_share_pct": 80
    });
    let decoded: BehaviorRuleConfig =
        serde_json::from_value(legacy_json).expect("legacy tb-v1 config must deserialize");
    assert_eq!(decoded, BehaviorRuleConfig::default());
}
