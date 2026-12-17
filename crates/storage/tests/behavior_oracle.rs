//! Independent reconciliation and ground-truth checks for the synthetic
//! traffic behavior dataset in `behavior_fixtures`.
//!
//! These tests validate the fixture set itself: pinned input digests, zero
//! tolerance per-minute ledger reconciliation, labeled per-rule truth, window
//! boundaries and coverage metadata. They intentionally avoid storage readers
//! and rule implementations so later replay tasks can reuse the same oracle.
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

mod behavior_fixtures;

use std::collections::{BTreeMap, BTreeSet};

use netqmon_storage::behavior::{
    BehaviorCompleteness, BehaviorGroupKey, BehaviorReasonCode, BehaviorRuleId, BehaviorScope,
    BehaviorWindow, CanonicalIp, DeviceGroupKey, PortGroupKey,
};
use netqmon_storage::engine::{DeviceId, GatewayId};

use behavior_fixtures::{
    MINUTE_MS, PINNED_DATASET_DIGEST, PINNED_SCENARIO_DIGESTS, RULE_VERSION, dataset, doc_v4,
    doc_v6, oracle, scenario, scenario_digest,
};

#[test]
fn dataset_digests_are_pinned() {
    let scenarios = dataset();
    let actual = behavior_fixtures::dataset_digest(&scenarios);
    let observed: Vec<(&str, String)> = scenarios
        .iter()
        .map(|scenario| (scenario.name, scenario_digest(scenario)))
        .collect();
    println!("dataset digest {actual}");
    for (name, digest) in &observed {
        println!("(\"{name}\", \"{digest}\"),");
    }
    assert_eq!(
        actual, PINNED_DATASET_DIGEST,
        "dataset digest drift; update the pinned constant and the README"
    );
    let pinned: BTreeMap<&str, &str> = PINNED_SCENARIO_DIGESTS.iter().copied().collect();
    assert_eq!(pinned.len(), observed.len(), "scenario digest count drift");
    for (name, digest) in &observed {
        assert_eq!(
            pinned.get(name).copied(),
            Some(digest.as_str()),
            "scenario digest drift for {name}"
        );
    }
}

#[test]
fn ledger_reconciles_every_window_gateway_device_minute_and_scope() {
    let mut cells = 0usize;
    for fixture in dataset() {
        for window in &fixture.windows {
            let actual = oracle::reconcile_ledger(&fixture.inputs, *window);
            let expected: BTreeMap<_, _> = fixture
                .ledger
                .iter()
                .filter(|(key, _)| key.window == *window)
                .map(|(key, bytes)| (key.clone(), *bytes))
                .collect();
            assert_eq!(
                actual.len(),
                expected.len(),
                "{}: ledger cell count for {window:?}",
                fixture.name
            );
            for (key, want) in &expected {
                let got = actual
                    .get(key)
                    .unwrap_or_else(|| panic!("{}: missing ledger cell {key:?}", fixture.name));
                assert_eq!(
                    (got.upload_bytes, got.download_bytes),
                    (want.upload_bytes, want.download_bytes),
                    "{}: ledger difference at {key:?}",
                    fixture.name
                );
                assert!(
                    want.upload_bytes + want.download_bytes > 0,
                    "{}: empty ledger cell {key:?}",
                    fixture.name
                );
                cells += 1;
            }
            let input_upload: u64 = fixture
                .inputs
                .iter()
                .filter(|input| {
                    window.contains_minute(input.window_minute_ms)
                        && (input.upload_bytes > 0 || input.download_bytes > 0)
                })
                .map(|input| input.upload_bytes)
                .sum();
            let input_download: u64 = fixture
                .inputs
                .iter()
                .filter(|input| {
                    window.contains_minute(input.window_minute_ms)
                        && (input.upload_bytes > 0 || input.download_bytes > 0)
                })
                .map(|input| input.download_bytes)
                .sum();
            assert_eq!(
                actual.values().map(|bytes| bytes.upload_bytes).sum::<u64>(),
                input_upload,
                "{}: upload conservation for {window:?}",
                fixture.name
            );
            assert_eq!(
                actual
                    .values()
                    .map(|bytes| bytes.download_bytes)
                    .sum::<u64>(),
                input_download,
                "{}: download conservation for {window:?}",
                fixture.name
            );
        }
        let mut outside = (0u64, 0u64);
        for input in &fixture.inputs {
            if !fixture
                .windows
                .iter()
                .any(|window| window.contains_minute(input.window_minute_ms))
            {
                outside.0 += input.upload_bytes;
                outside.1 += input.download_bytes;
            }
        }
        assert_eq!(
            outside,
            (
                fixture.out_of_window.upload_bytes,
                fixture.out_of_window.download_bytes
            ),
            "{}: out-of-window accounting",
            fixture.name
        );
    }
    assert!(cells >= 300, "only {cells} ledger cells were checked");
}

#[test]
fn half_open_windows_clip_minute_buckets() {
    let fixture = scenario("window_boundaries");
    for (window, minutes) in [
        (fixture.windows[0], 5usize),
        (fixture.windows[1], 10),
        (fixture.windows[2], 30),
    ] {
        let mut observed: Vec<i64> = fixture
            .ledger
            .keys()
            .filter(|key| key.window == window)
            .map(|key| key.minute_ms)
            .collect();
        observed.sort_unstable();
        observed.dedup();
        assert_eq!(observed.len(), minutes, "minute count for {window:?}");
        assert_eq!(observed[0], window.from_ms());
        assert_eq!(
            observed[minutes - 1],
            window.to_ms() - MINUTE_MS,
            "last whole minute for {window:?}"
        );
        assert!(!window.contains_minute(window.from_ms() - MINUTE_MS));
        assert!(window.contains_minute(window.from_ms()));
        assert!(window.contains_minute(window.to_ms() - MINUTE_MS));
        assert!(!window.contains_minute(window.to_ms()));
        assert!(!window.contains(window.from_ms() - 1));
        assert!(window.contains(window.to_ms() - 1));
        assert!(!window.contains(window.to_ms()));
    }
    // Zero-byte slice inside the window must not appear as an extra peer or ledger cell.
    assert!(
        fixture
            .inputs
            .iter()
            .any(|input| input.upload_bytes == 0 && input.download_bytes == 0),
        "window_boundaries must contain an explicit zero-byte slice"
    );
    let ten_min = fixture.windows[1];
    let dev_group = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(7),
        scope: BehaviorScope::Internet,
    });
    assert_eq!(
        oracle::feature_summary(&fixture.inputs, ten_min, &dev_group).distinct_remote_ips,
        2,
        "zero-byte slice on peer 2 must not be counted as an active peer"
    );
    assert!(fixture.out_of_window.upload_bytes > 0);
}

#[test]
fn cross_midnight_windows_keep_the_utc_minute_alignment() {
    let fixture = scenario("cross_midnight");
    let midnight = fixture.window().to_ms();
    for (window, minutes) in [
        (fixture.windows[0], 5usize),
        (fixture.windows[1], 10),
        (fixture.windows[2], 30),
    ] {
        assert_eq!(window.to_ms(), midnight);
        let mut observed: Vec<i64> = fixture
            .ledger
            .keys()
            .filter(|key| key.window == window)
            .map(|key| key.minute_ms)
            .collect();
        observed.sort_unstable();
        observed.dedup();
        assert_eq!(observed.len(), minutes);
        assert_eq!(observed[minutes - 1], midnight - MINUTE_MS);
        assert!(!window.contains_minute(midnight));
        assert!(
            !fixture
                .ledger
                .keys()
                .any(|key| key.minute_ms == midnight && key.window == window)
        );
    }
}

#[test]
fn identity_edges_preserve_unsigned_fields_and_gateway_isolation() {
    let fixture = scenario("identity_edges");
    let window = fixture.window();
    let v4 = doc_v4(0, 10);
    let mapped: std::net::IpAddr = "::ffff:192.0.2.10".parse().expect("v4-mapped address");
    assert_eq!(CanonicalIp::from(mapped), CanonicalIp::from(v4));

    let primary = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(42),
        client_ip: v4.into(),
        protocol: 6,
        client_port: 50_000,
        scope: BehaviorScope::Internet,
    });
    let secondary = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(2),
        ..match primary {
            BehaviorGroupKey::Port(key) => key,
            BehaviorGroupKey::Device(_) => unreachable!("port group"),
        }
    });
    let primary_features = oracle::feature_summary(&fixture.inputs, window, &primary);
    let secondary_features = oracle::feature_summary(&fixture.inputs, window, &secondary);
    assert_eq!(
        (
            primary_features.upload_bytes,
            primary_features.download_bytes
        ),
        (12_000, 2_000)
    );
    assert_eq!(primary_features.unique_sessions, 4);
    assert_eq!(secondary_features.upload_bytes, 4_000);
    assert_eq!(secondary_features.download_bytes, 0);

    let groups = oracle::group_keys(&fixture.inputs, window);
    assert!(groups.contains(&primary));
    assert!(groups.contains(&secondary));
    let mapped_key = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(42),
        client_ip: mapped.into(),
        protocol: 6,
        client_port: 50_000,
        scope: BehaviorScope::Internet,
    });
    assert_eq!(mapped_key, primary, "v4-mapped client folds into IPv4");
    assert!(groups.contains(&mapped_key));

    let v6 = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(42),
        client_ip: doc_v6(10).into(),
        protocol: 6,
        client_port: 50_000,
        scope: BehaviorScope::Internet,
    });
    assert_eq!(
        oracle::feature_summary(&fixture.inputs, window, &v6).upload_bytes,
        3_000
    );

    let unspecified = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(42),
        client_ip: doc_v4(0, 11).into(),
        protocol: 17,
        client_port: 0,
        scope: BehaviorScope::Internet,
    });
    let unspecified_features = oracle::feature_summary(&fixture.inputs, window, &unspecified);
    assert_eq!(unspecified_features.upload_bytes, 7_000);
    assert_eq!(unspecified_features.download_bytes, 0);
    assert_eq!(unspecified_features.unknown_bytes, 7_000);

    let unidentified = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId::UNIDENTIFIED,
        scope: BehaviorScope::Internet,
    });
    assert_eq!(
        oracle::feature_summary(&fixture.inputs, window, &unidentified).upload_bytes,
        8_000
    );

    let paired = BehaviorGroupKey::Port(PortGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(43),
        client_ip: doc_v4(0, 20).into(),
        protocol: 6,
        client_port: 50_001,
        scope: BehaviorScope::Internet,
    });
    let paired_features = oracle::feature_summary(&fixture.inputs, window, &paired);
    assert_eq!(paired_features.unique_sessions, 2);
    assert_eq!(paired_features.bidirectional_peers, 1);
}

#[test]
fn labeled_scenarios_match_declared_features_and_rules() {
    let mut labeled_groups = 0usize;
    for fixture in dataset() {
        for window in &fixture.windows {
            let groups = oracle::group_keys(&fixture.inputs, *window);
            if fixture.complete_labels {
                let declared: BTreeSet<BehaviorGroupKey> =
                    fixture.labels.iter().map(|label| label.group).collect();
                assert_eq!(
                    groups, declared,
                    "{}: observable groups differ from the labeled set",
                    fixture.name
                );
            }
            for label in &fixture.labels {
                assert!(
                    groups.contains(&label.group),
                    "{}: labeled group is not observable",
                    fixture.name
                );
                let features = oracle::feature_summary(&fixture.inputs, *window, &label.group);
                let diff = label.features.diff(&features);
                assert!(
                    diff.is_empty(),
                    "{}: feature drift for {:?}: {diff:?}",
                    fixture.name,
                    label.group
                );
                let complete_cov = oracle::complete_coverage(*window);
                let verdicts =
                    oracle::rule_verdicts(*window, &complete_cov, &label.group, &features);
                let applicable = oracle::applicable_rules(*window, &label.group);
                assert_eq!(
                    verdicts.len(),
                    applicable.len(),
                    "{}: unexpected verdict key set for {:?}",
                    fixture.name,
                    label.group
                );
                for rule in [
                    BehaviorRuleId::MultiPeerUpload,
                    BehaviorRuleId::SustainedUpload,
                    BehaviorRuleId::SustainedDownload,
                ] {
                    let expected = label
                        .rules
                        .get(&rule)
                        .unwrap_or_else(|| panic!("{}: missing label for {rule:?}", fixture.name));
                    if applicable.contains(&rule) {
                        let verdict = verdicts.get(&rule).unwrap_or_else(|| {
                            panic!("{}: missing verdict for {rule:?}", fixture.name)
                        });
                        assert_eq!(
                            verdict.hit, *expected,
                            "{}: {rule:?} ground truth for {:?}",
                            fixture.name, label.group
                        );
                        assert_eq!(verdict.rule_version, RULE_VERSION);
                    } else {
                        assert!(
                            !expected,
                            "{}: inapplicable rule {rule:?} cannot be labeled true",
                            fixture.name
                        );
                        assert!(!verdicts.contains_key(&rule));
                    }
                }
                labeled_groups += 1;
            }
        }
    }
    assert!(
        labeled_groups >= 40,
        "only {labeled_groups} labeled groups were checked"
    );
}

#[test]
fn rules_only_apply_to_complete_internet_ten_minute_groups() {
    let fixture = scenario("positive_multi_peer_known_app");
    let window = fixture.window();
    for duration in [
        behavior_fixtures::WINDOW_5M_MS,
        behavior_fixtures::WINDOW_30M_MS,
    ] {
        let other = BehaviorWindow::new(window.from_ms(), window.from_ms() + duration)
            .expect("aligned alternate window");
        let cov = oracle::complete_coverage(other);
        for group in oracle::group_keys(&fixture.inputs, other) {
            assert!(
                oracle::applicable_rules(other, &group).is_empty(),
                "rule applied to a {duration} ms window"
            );
            let features = oracle::feature_summary(&fixture.inputs, other, &group);
            let verdicts = oracle::rule_verdicts(other, &cov, &group, &features);
            assert!(verdicts.is_empty());
        }
    }
    let internal = scenario("negative_internal_scope");
    let internal_window = internal.window();
    let internal_cov = oracle::complete_coverage(internal_window);
    for group in oracle::group_keys(&internal.inputs, internal_window) {
        assert!(oracle::applicable_rules(internal_window, &group).is_empty());
        let features = oracle::feature_summary(&internal.inputs, internal_window, &group);
        let verdicts = oracle::rule_verdicts(internal_window, &internal_cov, &group, &features);
        assert!(verdicts.is_empty());
    }
    assert!(
        oracle::records_for_window(internal_window, &internal.inputs, &internal_cov).is_empty(),
        "non-Internet scope emits no behavior JSONL records"
    );
    // The same shape on the Internet scope triggers the rules when complete,
    // and emits an empty rules map when coverage is partial.
    let public = scenario("positive_multi_peer_known_app");
    let public_cov = oracle::complete_coverage(public.window());
    let port = public
        .labels
        .iter()
        .find(|label| label.rules[&BehaviorRuleId::MultiPeerUpload])
        .expect("multi-peer port label");
    let features = oracle::feature_summary(&public.inputs, public.window(), &port.group);
    let verdicts = oracle::rule_verdicts(public.window(), &public_cov, &port.group, &features);
    assert!(verdicts[&BehaviorRuleId::MultiPeerUpload].hit);

    let mut partial_cov = public_cov;
    partial_cov.completeness = BehaviorCompleteness::Partial;
    partial_cov.scan_partial = true;
    partial_cov
        .reason_codes
        .insert(BehaviorReasonCode::ScanPartial);
    for record in oracle::records_for_window(public.window(), &public.inputs, &partial_cov) {
        assert!(
            record.rules.is_empty(),
            "partial coverage must suppress rule verdicts even on qualifying ten-minute traffic"
        );
    }
}

#[test]
fn retention_and_loss_metadata_drive_partial_coverage() {
    let fixture = scenario("revision_and_retention");
    let window = fixture.window();
    let spec = fixture.coverage.as_ref().expect("coverage spec");
    let coverage = oracle::expected_coverage(window, spec);
    assert!(coverage.retention_clipped);
    assert_eq!(coverage.requested_from_ms, spec.requested.from_ms());
    assert_eq!(coverage.effective_from_ms, window.from_ms());
    assert_eq!(coverage.effective_to_ms, window.to_ms());
    assert_eq!(coverage.retained_from_ms, spec.retained_from_ms);
    assert_eq!(coverage.completeness, spec.expected_completeness);
    assert_eq!(coverage.completeness, BehaviorCompleteness::Partial);
    assert_eq!(coverage.reason_codes, spec.expected_reason_codes);
    assert_eq!(
        coverage.reason_codes,
        BTreeSet::from([
            BehaviorReasonCode::RetentionClipped,
            BehaviorReasonCode::DroppedContributions,
            BehaviorReasonCode::DetailLossOverlap,
        ])
    );
    assert!(coverage.scan_partial);
    assert!(coverage.detail_loss.overlaps_window);

    let records = oracle::records_for_window(window, &fixture.inputs, &coverage);
    assert!(!records.is_empty());
    for record in &records {
        assert_eq!(record.coverage, coverage);
        assert!(record.rules.is_empty());
    }
}

#[test]
fn copy_on_write_replacement_changes_the_superseded_cut_only() {
    let fixture = scenario("revision_and_retention");
    let window = fixture.window();
    assert!(!fixture.superseded.is_empty());
    let visible = oracle::reconcile_ledger(&fixture.inputs, window);
    let superseded = oracle::reconcile_ledger(&fixture.superseded, window);
    assert_ne!(visible, superseded);
    let visible_upload: u64 = visible.values().map(|bytes| bytes.upload_bytes).sum();
    let superseded_upload: u64 = superseded.values().map(|bytes| bytes.upload_bytes).sum();
    assert_eq!(visible_upload, 24_000);
    assert_eq!(superseded_upload, 10_000);

    let device = BehaviorGroupKey::Device(DeviceGroupKey {
        gateway_id: GatewayId(1),
        device_id: DeviceId(50),
        scope: BehaviorScope::Internet,
    });
    assert_eq!(
        oracle::feature_summary(&fixture.inputs, window, &device).unknown_bytes,
        0
    );
    assert_eq!(
        oracle::feature_summary(&fixture.superseded, window, &device).unknown_bytes,
        10_000
    );
}

#[test]
fn records_are_group_ordered_and_serialize_deterministically() {
    let fixture = scenario("identity_edges");
    let window = fixture.window();
    let coverage = oracle::complete_coverage(window);
    let records = oracle::records_for_window(window, &fixture.inputs, &coverage);
    assert!(records.len() >= 10);
    let mut reversed_inputs = fixture.inputs.clone();
    reversed_inputs.reverse();
    let reversed_records = oracle::records_for_window(window, &reversed_inputs, &coverage);
    assert_eq!(
        serde_json::to_string(&records).expect("records serialize"),
        serde_json::to_string(&reversed_records).expect("reversed records serialize"),
        "reversed input order must yield byte-identical records"
    );
    let mut sorted = records.clone();
    sorted.sort_by(|left, right| {
        left.window
            .cmp(&right.window)
            .then_with(|| left.group.cmp(&right.group))
    });
    assert_eq!(records, sorted);
    for record in &records {
        let rules: Vec<BehaviorRuleId> = record.rules.keys().copied().collect();
        let expected_rules: Vec<BehaviorRuleId> = oracle::applicable_rules(window, &record.group)
            .into_iter()
            .collect();
        assert_eq!(rules, expected_rules);
        let round_trip: netqmon_storage::behavior::BehaviorJsonlRecord =
            serde_json::from_str(&serde_json::to_string(record).expect("record serializes"))
                .expect("record deserializes");
        assert_eq!(&round_trip, record);
    }
    let jsonl: String = records
        .iter()
        .map(|record| {
            let mut line = serde_json::to_string(record).expect("record serializes");
            line.push('\n');
            line
        })
        .collect();
    assert_eq!(jsonl.lines().count(), records.len());
}

#[test]
fn every_slice_has_valid_session_id_and_matches_dictionary() {
    for fixture in dataset() {
        for slice in fixture.inputs.iter().chain(fixture.superseded.iter()) {
            let expected_prefix = format!("{}:", behavior_fixtures::gateway_text(slice.gateway_id));
            assert!(
                slice.session_id.starts_with(&expected_prefix),
                "{}: session_id prefix mismatch: {}",
                fixture.name,
                slice.session_id
            );
            // Both bracketed IP sections must carry the same address family octet count (4 or 16).
            let bracketed: Vec<&str> = slice
                .session_id
                .split('[')
                .skip(1)
                .filter_map(|part| part.split(']').next())
                .collect();
            assert_eq!(
                bracketed.len(),
                2,
                "{}: session_id must contain client and remote octet blocks: {}",
                fixture.name,
                slice.session_id
            );
            let client_octets = bracketed[0].split(", ").count();
            let remote_octets = bracketed[1].split(", ").count();
            assert_eq!(
                client_octets, remote_octets,
                "{}: client/remote address family mismatch in session_id {}",
                fixture.name, slice.session_id
            );
            assert!(
                client_octets == 4 || client_octets == 16,
                "{}: invalid octet count {client_octets} in {}",
                fixture.name,
                slice.session_id
            );
            assert_eq!(
                slice.is_unknown,
                behavior_fixtures::dictionary::is_unknown_application(slice.application_id),
                "{}: is_unknown contradicts dictionary for {:?}",
                fixture.name,
                slice.application_id
            );
        }
    }
}
