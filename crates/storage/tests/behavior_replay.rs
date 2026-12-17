//! Phase 1 offline integration, oracle parity, sensitivity, and end-to-end
//! frozen-snapshot replay suite (`TB-14`).
//!
//! All addresses come exclusively from RFC 5737 / RFC 3849 documentation ranges
//! and locally administered synthetic MACs (`02:00:00:00:00:xx`).

#![allow(clippy::too_many_lines)]

mod behavior_fixtures;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use netqmon_protocol::v1::{
    DeviceObservation, Direction, FlowDelta, FlowLifecycle, FlowScope, TelemetryBatch,
};
use netqmon_storage::behavior::reader::{
    ColdEnablement, FrozenBehaviorReader, FrozenSnapshotInventory,
};
use netqmon_storage::behavior::rules::{
    BehaviorLedgerKey, BehaviorRuleConfig, default_sensitivity_configs, encode_jsonl,
    evaluate_behavior, evaluate_sensitivity_matrix, is_device_any_rule_candidate,
    is_device_candidate_for_rule, summarize_ledger,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorCoverage, BehaviorGroupKey, BehaviorReasonCode,
    BehaviorRuleId, BehaviorScope, BehaviorWindow, CanonicalIp, DeviceGroupKey, PortGroupKey,
};
use netqmon_storage::engine::{DeviceId, GatewayId, TimeWindow, TrafficEngine, TrafficRetention};
use netqmon_storage::{FlowAttribution, PersistDisposition};

use behavior_fixtures::{
    PINNED_DATASET_DIGEST, WINDOW_5M_MS, WINDOW_10M_MS, WINDOW_30M_MS, dataset, dataset_digest,
    oracle, peer_ip, scenario,
};

const M: i64 = 60_000;
const T0: i64 = 864_000_000;
const POLICY: TrafficRetention = TrafficRetention {
    minute_days: 1,
    hour_days: 2,
    day_days: 3,
};
const ALL_RULES: [BehaviorRuleId; 3] = [
    BehaviorRuleId::MultiPeerUpload,
    BehaviorRuleId::SustainedUpload,
    BehaviorRuleId::SustainedDownload,
];

fn test_budget() -> BehaviorBudget {
    BehaviorBudget {
        max_wall_time_ms: 60_000,
        ..BehaviorBudget::default()
    }
}

fn scenario_coverage(
    fixture: &behavior_fixtures::Scenario,
    window: BehaviorWindow,
) -> BehaviorCoverage {
    fixture.coverage.as_ref().map_or_else(
        || oracle::complete_coverage(window),
        |spec| oracle::expected_coverage(window, spec),
    )
}

fn group_identity(group: BehaviorGroupKey) -> (GatewayId, DeviceId, BehaviorScope) {
    match group {
        BehaviorGroupKey::Device(key) => (key.gateway_id, key.device_id, key.scope),
        BehaviorGroupKey::Port(key) => (key.gateway_id, key.device_id, key.scope),
    }
}

fn rule_matches_group_kind(rule: BehaviorRuleId, group: BehaviorGroupKey) -> bool {
    matches!(
        (rule, group),
        (BehaviorRuleId::MultiPeerUpload, BehaviorGroupKey::Port(_))
            | (
                BehaviorRuleId::SustainedUpload | BehaviorRuleId::SustainedDownload,
                BehaviorGroupKey::Device(_),
            )
    )
}

#[test]
fn zero_diff_ledger_reconciliation_across_all_30_scenarios() {
    let scenarios = dataset();
    assert_eq!(scenarios.len(), 30, "expected 30 TB-13 synthetic scenarios");
    let digest = dataset_digest(&scenarios);
    assert_eq!(digest, PINNED_DATASET_DIGEST, "pinned dataset SHA-256");

    let mut total_windows = 0_usize;
    let mut total_cells = 0_usize;
    let mut grand_upload = 0_u128;
    let mut grand_download = 0_u128;

    for fixture in &scenarios {
        for &window in &fixture.windows {
            total_windows += 1;
            let actual = summarize_ledger(window, &fixture.inputs);
            assert!(
                !actual.counter_overflow,
                "{}: unexpected ledger counter overflow for {window:?}",
                fixture.name
            );
            let expected = oracle::reconcile_ledger(&fixture.inputs, window);
            assert_eq!(
                actual.totals.len(),
                expected.len(),
                "{}: ledger cell count mismatch for {window:?}",
                fixture.name
            );

            for (oracle_key, want) in &expected {
                let rule_key = BehaviorLedgerKey {
                    gateway_id: oracle_key.gateway_id,
                    device_id: oracle_key.device_id,
                    scope: oracle_key.scope,
                    window_minute_ms: oracle_key.minute_ms,
                };
                let got = actual.totals.get(&rule_key).unwrap_or_else(|| {
                    panic!(
                        "{}: missing ledger cell {rule_key:?} for {window:?}",
                        fixture.name
                    )
                });
                let diff_up = got.upload_bytes.abs_diff(want.upload_bytes);
                let diff_down = got.download_bytes.abs_diff(want.download_bytes);
                assert_eq!(
                    (diff_up, diff_down),
                    (0, 0),
                    "{}: non-zero ledger diff at {rule_key:?}: got={got:?} want={want:?}",
                    fixture.name
                );
                total_cells += 1;
                grand_upload += u128::from(got.upload_bytes);
                grand_download += u128::from(got.download_bytes);
            }
        }
    }

    assert!(total_cells >= 300, "expected >= 300 ledger cells");
    println!(
        "[TB-14 LEDGER] dataset_sha256={digest} scenarios={} windows={} cells={} \
         upload_bytes={} download_bytes={} diff=0",
        scenarios.len(),
        total_windows,
        total_cells,
        grand_upload,
        grand_download
    );
}

#[test]
fn byte_for_byte_jsonl_parity_across_all_30_scenarios() {
    let scenarios = dataset();
    assert_eq!(scenarios.len(), 30);

    let config = BehaviorRuleConfig::default();
    let budget = test_budget();

    let mut total_windows = 0_usize;
    let mut total_records = 0_usize;
    let mut saw_complete = false;
    let mut saw_partial = false;
    let mut saw_unidentified = false;
    let mut saw_non_internet_scenario = false;
    let mut durations_seen = BTreeSet::new();

    for fixture in &scenarios {
        for &window in &fixture.windows {
            total_windows += 1;
            durations_seen.insert(window.duration_ms());

            let base_cov = scenario_coverage(fixture, window);
            let output = evaluate_behavior(
                window,
                base_cov.clone(),
                budget,
                config.clone(),
                &fixture.inputs,
            );
            let expected_records = oracle::records_for_window(window, &fixture.inputs, &base_cov);

            let actual_jsonl = encode_jsonl(&output.records).expect("encode actual jsonl");
            let mut expected_jsonl = String::new();
            for rec in &expected_records {
                expected_jsonl.push_str(&serde_json::to_string(rec).expect("serialize oracle rec"));
                expected_jsonl.push('\n');
            }
            assert_eq!(
                actual_jsonl, expected_jsonl,
                "{}: byte-for-byte JSONL mismatch for {window:?}",
                fixture.name
            );

            // Order invariance: reversing input slices must produce identical JSONL.
            let mut reversed = fixture.inputs.clone();
            reversed.reverse();
            let reversed_output =
                evaluate_behavior(window, base_cov.clone(), budget, config.clone(), &reversed);
            let reversed_jsonl =
                encode_jsonl(&reversed_output.records).expect("encode reversed jsonl");
            assert_eq!(
                actual_jsonl, reversed_jsonl,
                "{}: reversed input order changed JSONL for {window:?}",
                fixture.name
            );

            if output.coverage.completeness == BehaviorCompleteness::Complete {
                saw_complete = true;
            }
            if output.coverage.completeness == BehaviorCompleteness::Partial {
                saw_partial = true;
                for rec in &output.records {
                    assert!(
                        rec.rules.is_empty(),
                        "{}: partial coverage must suppress all rules",
                        fixture.name
                    );
                }
            }
            if output
                .records
                .iter()
                .any(|rec| group_identity(rec.group).1 == DeviceId::UNIDENTIFIED)
            {
                saw_unidentified = true;
            }
            if fixture.name == "negative_internal_scope" {
                assert!(
                    output.records.is_empty(),
                    "non-Internet scenario must emit zero behavior JSONL records"
                );
                saw_non_internet_scenario = true;
            }
            total_records += output.records.len();
        }
    }

    // Also verify forced partial coverage on a qualifying positive scenario.
    let positive = scenario("positive_multi_peer_known_app");
    let pos_win = positive.window();
    let mut forced_partial = oracle::complete_coverage(pos_win);
    forced_partial.completeness = BehaviorCompleteness::Partial;
    forced_partial.scan_partial = true;
    forced_partial
        .reason_codes
        .insert(BehaviorReasonCode::ScanPartial);
    let partial_out = evaluate_behavior(
        pos_win,
        forced_partial.clone(),
        budget,
        config,
        &positive.inputs,
    );
    let partial_oracle = oracle::records_for_window(pos_win, &positive.inputs, &forced_partial);
    assert_eq!(
        encode_jsonl(&partial_out.records).expect("encode forced partial actual"),
        encode_jsonl(&partial_oracle).expect("encode forced partial oracle"),
        "forced partial coverage JSONL parity"
    );
    assert!(
        !partial_out.records.is_empty() && partial_out.records.iter().all(|r| r.rules.is_empty()),
        "forced partial coverage must emit empty rules map"
    );

    assert!(saw_complete && saw_partial && saw_unidentified && saw_non_internet_scenario);
    assert!(durations_seen.contains(&WINDOW_5M_MS));
    assert!(durations_seen.contains(&WINDOW_10M_MS));
    assert!(durations_seen.contains(&WINDOW_30M_MS));

    println!(
        "[TB-14 PARITY] scenarios={} windows={} records={} byte_identical=true \
         order_invariant=true durations_ms={durations_seen:?}",
        scenarios.len(),
        total_windows,
        total_records
    );
}

#[test]
fn candidate_prefilter_zero_missed_golden_positives() {
    let config = BehaviorRuleConfig::default();
    let scenarios = dataset();

    let mut golden_positives: BTreeMap<BehaviorRuleId, usize> =
        ALL_RULES.into_iter().map(|r| (r, 0)).collect();
    let mut golden_missed: BTreeMap<BehaviorRuleId, usize> =
        ALL_RULES.into_iter().map(|r| (r, 0)).collect();
    let mut total_internet_devices = 0_usize;
    let mut any_candidate_devices = 0_usize;
    let mut rule_candidate_devices: BTreeMap<BehaviorRuleId, usize> =
        ALL_RULES.into_iter().map(|r| (r, 0)).collect();

    for fixture in &scenarios {
        if fixture.labels.is_empty() {
            continue;
        }
        let window = fixture.window();
        let ledger = summarize_ledger(window, &fixture.inputs);

        let mut per_device: BTreeMap<(GatewayId, DeviceId), (u64, u64)> = BTreeMap::new();
        for (key, totals) in &ledger.totals {
            if key.scope != BehaviorScope::Internet || key.device_id == DeviceId::UNIDENTIFIED {
                continue;
            }
            let entry = per_device
                .entry((key.gateway_id, key.device_id))
                .or_default();
            entry.0 = entry.0.saturating_add(totals.upload_bytes);
            entry.1 = entry.1.saturating_add(totals.download_bytes);
        }

        total_internet_devices += per_device.len();
        for &(upload, download) in per_device.values() {
            if is_device_any_rule_candidate(upload, download, &config) {
                any_candidate_devices += 1;
            }
            for rule in ALL_RULES {
                if is_device_candidate_for_rule(rule, upload, download, &config) {
                    *rule_candidate_devices.get_mut(&rule).unwrap() += 1;
                }
            }
        }

        for label in &fixture.labels {
            let (gw, dev, scope) = group_identity(label.group);
            for rule in ALL_RULES {
                if label.rules.get(&rule).copied().unwrap_or(false) {
                    assert_eq!(scope, BehaviorScope::Internet);
                    assert_ne!(dev, DeviceId::UNIDENTIFIED);
                    *golden_positives.get_mut(&rule).unwrap() += 1;
                    let (upload, download) =
                        per_device.get(&(gw, dev)).copied().unwrap_or_else(|| {
                            panic!("{}: missing device ledger totals", fixture.name)
                        });
                    let pass_rule = is_device_candidate_for_rule(rule, upload, download, &config);
                    let pass_any = is_device_any_rule_candidate(upload, download, &config);
                    if !pass_rule || !pass_any {
                        *golden_missed.get_mut(&rule).unwrap() += 1;
                    }
                    assert!(
                        pass_rule && pass_any,
                        "{}: candidate pre-filter missed golden positive for {rule:?} \
                         (upload={upload}, download={download})",
                        fixture.name
                    );
                }
            }
        }
    }

    println!(
        "[TB-14 CANDIDATE] total_internet_devices={total_internet_devices} \
         any_rule_candidates={any_candidate_devices}"
    );
    for rule in ALL_RULES {
        let pos = golden_positives[&rule];
        let missed = golden_missed[&rule];
        let cand = rule_candidate_devices[&rule];
        assert!(pos > 0, "expected golden positives for {rule:?}");
        assert_eq!(missed, 0, "missed golden positives for {rule:?}");
        println!(
            "  rule={rule:?} golden_positives={pos} missed={missed} recall=100.00% \
             candidate_devices={cand}/{total_internet_devices}"
        );
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ConfusionCounts {
    tp: usize,
    fp: usize,
    fn_: usize,
    tn: usize,
}

impl ConfusionCounts {
    fn record(&mut self, truth: bool, predicted: bool) {
        match (truth, predicted) {
            (true, true) => self.tp += 1,
            (false, true) => self.fp += 1,
            (true, false) => self.fn_ += 1,
            (false, false) => self.tn += 1,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn precision(self) -> f64 {
        let denom = self.tp + self.fp;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn recall(self) -> f64 {
        let denom = self.tp + self.fn_;
        if denom == 0 {
            1.0
        } else {
            self.tp as f64 / denom as f64
        }
    }
}

#[test]
fn confusion_matrix_and_sensitivity_report() {
    let scenarios = dataset();
    let configs = default_sensitivity_configs();
    let budget = test_budget();

    let mut total_windows = 0_usize;
    let mut partial_windows = 0_usize;
    let mut labeled_scenarios = 0_usize;
    let mut matrices: BTreeMap<String, BTreeMap<BehaviorRuleId, ConfusionCounts>> = configs
        .iter()
        .map(|cfg| {
            (
                cfg.rule_version.clone(),
                ALL_RULES
                    .into_iter()
                    .map(|r| (r, ConfusionCounts::default()))
                    .collect(),
            )
        })
        .collect();
    let mut delta_log: BTreeMap<String, Vec<String>> = configs
        .iter()
        .map(|cfg| (cfg.rule_version.clone(), Vec::new()))
        .collect();

    let mut reason_counts: BTreeMap<BehaviorReasonCode, usize> = BTreeMap::new();
    for fixture in &scenarios {
        for &window in &fixture.windows {
            total_windows += 1;
            let base_cov = scenario_coverage(fixture, window);
            let actual_eval = evaluate_behavior(
                window,
                base_cov.clone(),
                budget,
                configs[0].clone(),
                &fixture.inputs,
            );
            if actual_eval.coverage.completeness == BehaviorCompleteness::Partial {
                partial_windows += 1;
                for &reason in &actual_eval.coverage.reason_codes {
                    *reason_counts.entry(reason).or_default() += 1;
                }
            }
            if !fixture.complete_labels
                || actual_eval.coverage.completeness != BehaviorCompleteness::Complete
            {
                continue;
            }
            labeled_scenarios += 1;

            let evals =
                evaluate_sensitivity_matrix(window, &base_cov, budget, &configs, &fixture.inputs);
            let baseline = &evals[0];

            for eval in &evals {
                let mut verdict_lookup: BTreeMap<(BehaviorGroupKey, BehaviorRuleId), bool> =
                    BTreeMap::new();
                for rec in &eval.output.records {
                    for (&rule, verdict) in &rec.rules {
                        verdict_lookup.insert((rec.group, rule), verdict.hit);
                    }
                }
                let mut base_lookup: BTreeMap<(BehaviorGroupKey, BehaviorRuleId), bool> =
                    BTreeMap::new();
                for rec in &baseline.output.records {
                    for (&rule, verdict) in &rec.rules {
                        base_lookup.insert((rec.group, rule), verdict.hit);
                    }
                }

                for label in &fixture.labels {
                    for rule in ALL_RULES {
                        if !rule_matches_group_kind(rule, label.group) {
                            continue;
                        }
                        let truth = label.rules[&rule];
                        let pred = verdict_lookup
                            .get(&(label.group, rule))
                            .copied()
                            .unwrap_or(false);
                        matrices
                            .get_mut(&eval.rule_version)
                            .unwrap()
                            .get_mut(&rule)
                            .unwrap()
                            .record(truth, pred);

                        let base_pred = base_lookup
                            .get(&(label.group, rule))
                            .copied()
                            .unwrap_or(false);
                        if pred != base_pred {
                            delta_log
                                .get_mut(&eval.rule_version)
                                .unwrap()
                                .push(format!("{}:{rule:?} ({base_pred}->{pred})", fixture.name));
                        }
                    }
                }
            }
        }
    }

    assert_eq!(
        labeled_scenarios, 26,
        "expected 26 complete-labeled scenarios"
    );
    #[allow(clippy::cast_precision_loss)]
    let partial_rate = partial_windows as f64 * 100.0 / total_windows as f64;
    println!(
        "[TB-14 CONFUSION] scenarios={} complete_labeled_scenarios={labeled_scenarios} \
         total_windows={total_windows} partial_windows={partial_windows} ({partial_rate:.2}%) \
         reason_counts={reason_counts:?}",
        scenarios.len()
    );
    assert_eq!(
        reason_counts.get(&BehaviorReasonCode::RetentionClipped),
        Some(&1)
    );
    assert_eq!(
        reason_counts.get(&BehaviorReasonCode::DroppedContributions),
        Some(&1)
    );
    assert_eq!(
        reason_counts.get(&BehaviorReasonCode::DetailLossOverlap),
        Some(&1)
    );

    for cfg in &configs {
        let ver = &cfg.rule_version;
        let per_rule = &matrices[ver];
        println!("  variant={ver}");
        for rule in ALL_RULES {
            let c = per_rule[&rule];
            println!(
                "    rule={rule:?} TP={} FP={} FN={} TN={} precision={:.2}% recall={:.2}%",
                c.tp,
                c.fp,
                c.fn_,
                c.tn,
                c.precision() * 100.0,
                c.recall() * 100.0
            );
            if ver == "tb-v1" {
                assert!(c.tp > 0, "expected TP > 0 for baseline {rule:?}");
                assert_eq!(c.fp, 0, "expected 0 FP for baseline {rule:?}");
                assert_eq!(c.fn_, 0, "expected 0 FN for baseline {rule:?}");
            }
        }
        let deltas = &delta_log[ver];
        println!("    deltas_vs_tb-v1 ({}): {deltas:?}", deltas.len());
    }
}

fn ip_bytes(ip: IpAddr) -> (u32, Vec<u8>) {
    match ip {
        IpAddr::V4(v4) => (4, v4.octets().to_vec()),
        IpAddr::V6(v6) => (6, v6.octets().to_vec()),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_flow_delta(
    mac: &[u8],
    client_ip: IpAddr,
    client_port: u32,
    remote_ip: IpAddr,
    remote_port: u32,
    scope: FlowScope,
    direction: Direction,
    first_seen_ms: i64,
    last_seen_ms: i64,
    bytes: u64,
) -> FlowDelta {
    let (ip_version, client_bytes) = ip_bytes(client_ip);
    let (remote_version, remote_bytes) = ip_bytes(remote_ip);
    assert_eq!(ip_version, remote_version);
    FlowDelta {
        ip_version,
        protocol: 6,
        client_ip: client_bytes,
        client_port,
        remote_ip: remote_bytes,
        remote_port,
        direction: direction as i32,
        scope: scope as i32,
        lifecycle: FlowLifecycle::Active as i32,
        first_seen_unix_ms: first_seen_ms.unsigned_abs(),
        last_seen_unix_ms: last_seen_ms.unsigned_abs(),
        upload_bytes: if direction == Direction::Download {
            0
        } else {
            bytes
        },
        download_bytes: if direction == Direction::Download {
            bytes
        } else {
            0
        },
        packets: 1,
        client_mac: mac.to_vec(),
        ..Default::default()
    }
}

fn append_e2e_batch(
    engine: &mut TrafficEngine,
    sequence: u64,
    flows: Vec<FlowDelta>,
    device_macs: &[[u8; 6]],
) -> PersistDisposition {
    let sent_at = flows
        .iter()
        .map(|f| f.last_seen_unix_ms)
        .max()
        .expect("nonempty batch");
    let device_observations = device_macs
        .iter()
        .enumerate()
        .map(|(idx, mac)| DeviceObservation {
            mac: mac.to_vec(),
            hostname: format!("synthetic-dev-{}", idx + 1),
            last_seen_unix_ms: sent_at,
            ..DeviceObservation::default()
        })
        .collect();
    engine
        .append_batch(
            &TelemetryBatch {
                gateway_id: "gw-e2e".into(),
                boot_id: "boot-e2e".into(),
                sequence,
                sent_at,
                flows,
                device_observations,
                ..Default::default()
            },
            &[],
            sent_at,
        )
        .expect("append batch")
}

#[test]
fn end_to_end_frozen_snapshot_replay_5m_10m_30m() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = TrafficEngine::open(dir.path()).expect("open TrafficEngine");
    // Seed a clean detail-loss marker strictly before T0 so coverage is Complete.
    engine
        .maintain_traffic((T0 - M).unsigned_abs(), POLICY)
        .expect("initial maintain_traffic");

    // Synthetic RFC 5737 client IPs and locally-administered IEEE 802.3 MACs.
    let dev1_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let dev2_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    let dev3_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
    let dev4_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
    let dev5_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x05];
    let all_macs = [dev1_mac, dev2_mac, dev3_mac, dev4_mac, dev5_mac];

    let dev1_ip: IpAddr = "192.0.2.11".parse().unwrap();
    let dev2_ip: IpAddr = "192.0.2.12".parse().unwrap();
    let dev3_ip: IpAddr = "192.0.2.13".parse().unwrap();
    let dev4_ip: IpAddr = "192.0.2.14".parse().unwrap();
    let dev5_ip: IpAddr = "192.0.2.15".parse().unwrap();
    let unid_ip: IpAddr = "192.0.2.16".parse().unwrap();

    let mut seq = 0_u64;

    // Early 30m-only activity at minute 5 so 30m differs from 10m and 5m.
    append_e2e_batch(
        &mut engine,
        seq,
        vec![make_flow_delta(
            &dev2_mac,
            dev2_ip,
            51_002,
            peer_ip(10),
            443,
            FlowScope::Internet,
            Direction::Upload,
            T0 + 5 * M + 100,
            T0 + 5 * M + 100,
            500_000,
        )],
        &all_macs,
    );
    seq += 1;

    // Track exact FlowDelta for COW reclassification on Device 2's Peer 1 upload session.
    let dev2_cow_start = T0 + 20 * M + 100;
    let dev2_cow_peer = peer_ip(1);
    let mut dev2_cow_target = None;

    // Phase A: Minutes 20..25 (will be cooled into cpart at T0 + 26*M).
    // Device 1: 520 multi-peer upload positive across 6 minutes (20..25 cold + 29 hot).
    // Device 2: sustained upload backup positive across 9 minutes (20..28 cold + 29 hot)
    //           with cross-direction Upload + Download + Unspecified.
    // Device 3: sustained download update positive across 9 minutes (20..28 cold + 29 hot).
    // Device 4: 600-peer high-fanout low-byte browsing negative across 6 minutes (20..25 + 29).
    // Device 5: 520-peer heavy Internal-scope upload negative across 8 minutes (20..27 + 29).
    let dev1_minutes = [20_i64, 21, 22, 23, 24, 29];
    let dev2_minutes = [20_i64, 21, 22, 23, 24, 25, 26, 27, 29];
    let dev3_minutes = [20_i64, 21, 22, 23, 24, 25, 26, 27, 29];
    let dev4_minutes = [20_i64, 21, 22, 23, 24, 29];
    let dev5_minutes = [20_i64, 21, 22, 23, 24, 25, 26, 29];

    let build_minute_flows = |minute: i64, cow_target: &mut Option<FlowDelta>| -> Vec<FlowDelta> {
        let ts = T0 + minute * M + 100;
        let mut flows = Vec::new();

        // Device 1: MultiPeerUpload positive (520 distinct peers, 150 KiB-ish = 150_000 B each => 78 MB, 6 active mins).
        if let Some(slot) = dev1_minutes.iter().position(|&m| m == minute) {
            for peer_idx in (slot..520).step_by(dev1_minutes.len()) {
                flows.push(make_flow_delta(
                    &dev1_mac,
                    dev1_ip,
                    51_001,
                    peer_ip(peer_idx as u64),
                    443,
                    FlowScope::Internet,
                    Direction::Upload,
                    ts,
                    ts,
                    150_000,
                ));
            }
            if minute == 20 {
                // Paired download on peer 0 -> exercises bidirectional peer & upload share (78M/79M = 98.7%).
                flows.push(make_flow_delta(
                    &dev1_mac,
                    dev1_ip,
                    51_001,
                    peer_ip(0),
                    443,
                    FlowScope::Internet,
                    Direction::Download,
                    ts,
                    ts,
                    1_000_000,
                ));
            }
        }

        // Device 2: SustainedUpload positive (3 peers, Upload + Unspecified + Download across 9 mins).
        if dev2_minutes.contains(&minute) {
            let up = make_flow_delta(
                &dev2_mac,
                dev2_ip,
                51_002,
                dev2_cow_peer,
                443,
                FlowScope::Internet,
                Direction::Upload,
                dev2_cow_start,
                ts,
                7_000_000,
            );
            if minute == 24 {
                *cow_target = Some(up.clone());
            }
            flows.push(up);
            flows.push(make_flow_delta(
                &dev2_mac,
                dev2_ip,
                51_002,
                peer_ip(2),
                443,
                FlowScope::Internet,
                Direction::Unspecified,
                dev2_cow_start,
                ts,
                2_000_000,
            ));
            flows.push(make_flow_delta(
                &dev2_mac,
                dev2_ip,
                51_002,
                peer_ip(3),
                443,
                FlowScope::Internet,
                Direction::Download,
                dev2_cow_start,
                ts,
                500_000,
            ));
        }

        // Device 3: SustainedDownload positive (3 peers, 10 MB/min down + 0.5 MB/min up across 9 mins).
        if dev3_minutes.contains(&minute) {
            for idx in 0..3_u64 {
                let down_bytes = if idx == 0 { 4_000_000 } else { 3_000_000 };
                flows.push(make_flow_delta(
                    &dev3_mac,
                    dev3_ip,
                    51_003,
                    peer_ip(520 + idx),
                    443,
                    FlowScope::Internet,
                    Direction::Download,
                    T0 + 20 * M + 100,
                    ts,
                    down_bytes,
                ));
            }
            flows.push(make_flow_delta(
                &dev3_mac,
                dev3_ip,
                51_003,
                peer_ip(520),
                443,
                FlowScope::Internet,
                Direction::Upload,
                T0 + 20 * M + 100,
                ts,
                500_000,
            ));
        }

        // Device 4: High-fanout low-byte browsing negative (600 peers, 2 KB up + 4 KB down each).
        if let Some(slot) = dev4_minutes.iter().position(|&m| m == minute) {
            for peer_idx in (slot..600).step_by(dev4_minutes.len()) {
                flows.push(make_flow_delta(
                    &dev4_mac,
                    dev4_ip,
                    51_004,
                    peer_ip(peer_idx as u64),
                    443,
                    FlowScope::Internet,
                    Direction::Upload,
                    ts,
                    ts,
                    2_000,
                ));
                flows.push(make_flow_delta(
                    &dev4_mac,
                    dev4_ip,
                    51_004,
                    peer_ip(peer_idx as u64),
                    443,
                    FlowScope::Internet,
                    Direction::Download,
                    ts,
                    ts,
                    4_000,
                ));
            }
        }

        // Device 5: Internal-scope heavy upload negative (520 peers, 200_000 B each => 104 MB, 8 active mins).
        if let Some(slot) = dev5_minutes.iter().position(|&m| m == minute) {
            for peer_idx in (slot..520).step_by(dev5_minutes.len()) {
                flows.push(make_flow_delta(
                    &dev5_mac,
                    dev5_ip,
                    51_005,
                    peer_ip(peer_idx as u64),
                    443,
                    FlowScope::Internal,
                    Direction::Upload,
                    ts,
                    ts,
                    200_000,
                ));
            }
        }

        // Unidentified Internet slice at hot minute 29.
        if minute == 29 {
            flows.push(make_flow_delta(
                &[],
                unid_ip,
                51_006,
                peer_ip(700),
                443,
                FlowScope::Internet,
                Direction::Upload,
                ts,
                ts,
                128_000,
            ));
        }

        flows
    };

    for minute in 20..25 {
        let flows = build_minute_flows(minute, &mut dev2_cow_target);
        assert!(matches!(
            append_e2e_batch(&mut engine, seq, flows, &all_macs),
            PersistDisposition::Accepted
        ));
        seq += 1;
    }

    // Cool minutes 5 and 20..25 into cold cpart.
    engine
        .maintain_traffic((T0 + 26 * M).unsigned_abs(), POLICY)
        .expect("mid checkpoint");

    // Trigger COW reclassification on cooled Device 2 Peer 1 Upload session.
    let target = dev2_cow_target.take().expect("cow target flow");
    engine
        .reclassify_flow(
            "gw-e2e",
            &target,
            &FlowAttribution {
                application_id: "e2e-synthetic-backup".into(),
                application_confidence: 1.0,
                ..Default::default()
            },
            (T0 + 26 * M).unsigned_abs(),
        )
        .expect("reclassify cooled flow for COW");

    // Phase B: Minutes 25..30 (minute 29 stays hot when checkpointed at T0 + 30*M because
    // cool_before_ms = T0 + 30*M - 60_000 = T0 + 29*M and ts = T0 + 29*M + 100 >= cool_before_ms).
    for minute in 25..30 {
        let flows = build_minute_flows(minute, &mut dev2_cow_target);
        if !flows.is_empty() {
            assert!(matches!(
                append_e2e_batch(&mut engine, seq, flows, &all_macs),
                PersistDisposition::Accepted
            ));
            seq += 1;
        }
    }

    engine
        .maintain_traffic((T0 + 30 * M).unsigned_abs(), POLICY)
        .expect("final checkpoint");

    // Capture trusted frozen inventory once; open read-only reader.
    let inventory =
        FrozenSnapshotInventory::capture(dir.path(), ColdEnablement::default()).expect("capture");
    assert!(
        inventory.contribution_generation.is_some(),
        "expected cold contribution generation"
    );
    let reader = FrozenBehaviorReader::open(dir.path(), &inventory).expect("open frozen reader");

    let windows = [
        ("5m", BehaviorWindow::new(T0 + 25 * M, T0 + 30 * M).unwrap()),
        (
            "10m",
            BehaviorWindow::new(T0 + 20 * M, T0 + 30 * M).unwrap(),
        ),
        ("30m", BehaviorWindow::new(T0, T0 + 30 * M).unwrap()),
    ];
    let budget = test_budget();
    let config = BehaviorRuleConfig::default();

    for (label, window) in windows {
        let read_1 = reader
            .read_window(window, budget)
            .expect("first frozen read");
        let read_2 = reader
            .read_window(window, budget)
            .expect("second frozen read");

        assert_eq!(
            read_1.coverage.completeness,
            BehaviorCompleteness::Complete,
            "{label}: expected complete coverage, got {:?}",
            read_1.coverage
        );
        assert!(read_1.coverage.reason_codes.is_empty());
        assert!(
            read_1.stats.hot_rows > 0 && read_1.stats.cold_rows_matched > 0,
            "{label}: expected both hot and cold rows across cooling boundary, stats={:?}",
            read_1.stats
        );
        let expected_amp = if read_1.stats.cold_rows_matched > 0 {
            #[allow(clippy::cast_precision_loss)]
            Some(read_1.stats.cold_rows_decoded as f64 / read_1.stats.cold_rows_matched as f64)
        } else {
            None
        };
        assert_eq!(read_1.read_amplification, expected_amp);

        // 0-diff ledger reconciliation against TrafficEngine rollups.
        let actual_ledger = summarize_ledger(window, &read_1.records);
        assert!(!actual_ledger.counter_overflow);
        let mut engine_ledger: BTreeMap<BehaviorLedgerKey, (u64, u64)> = BTreeMap::new();
        for fact in engine
            .query_window(TimeWindow {
                from_ms: window.from_ms(),
                to_ms: window.to_ms(),
            })
            .expect("query TrafficEngine window")
        {
            if fact.upload_bytes == 0 && fact.download_bytes == 0 {
                continue;
            }
            let key = BehaviorLedgerKey {
                gateway_id: fact.gateway_id,
                device_id: fact.device_id,
                scope: fact.scope.into(),
                window_minute_ms: fact.bucket_start_ms,
            };
            let entry = engine_ledger.entry(key).or_default();
            entry.0 += fact.upload_bytes;
            entry.1 += fact.download_bytes;
        }
        assert_eq!(
            actual_ledger.totals.len(),
            engine_ledger.len(),
            "{label}: ledger cell count vs TrafficEngine"
        );
        for (key, &(want_up, want_down)) in &engine_ledger {
            let got = actual_ledger.totals.get(key).unwrap_or_else(|| {
                panic!("{label}: missing ledger cell {key:?}");
            });
            assert_eq!(
                (got.upload_bytes, got.download_bytes),
                (want_up, want_down),
                "{label}: ledger diff vs TrafficEngine at {key:?}"
            );
        }

        // Repeat evaluation twice and assert byte-for-byte determinism.
        let eval_1 = evaluate_behavior(
            window,
            read_1.coverage.clone(),
            budget,
            config.clone(),
            &read_1.records,
        );
        let eval_2 = evaluate_behavior(
            window,
            read_2.coverage.clone(),
            budget,
            config.clone(),
            &read_2.records,
        );
        let jsonl_1 = encode_jsonl(&eval_1.records).expect("encode jsonl 1");
        let jsonl_2 = encode_jsonl(&eval_2.records).expect("encode jsonl 2");
        assert_eq!(
            jsonl_1, jsonl_2,
            "{label}: repeated replay produced divergent JSONL"
        );

        println!(
            "[TB-14 E2E {label}] hot_rows={} cold_decoded={} cold_matched={} \
             row_groups={} read_amp={:?} decode_us={} records={} ledger_cells={} diff=0",
            read_1.stats.hot_rows,
            read_1.stats.cold_rows_decoded,
            read_1.stats.cold_rows_matched,
            read_1.stats.cold_row_groups_read,
            read_1.read_amplification,
            read_1.stats.decode_us,
            eval_1.records.len(),
            actual_ledger.totals.len()
        );

        if label == "10m" {
            // Map each synthetic client IP to its resolved (GatewayId, DeviceId) from records.
            let mut by_client_ip: BTreeMap<CanonicalIp, (GatewayId, DeviceId)> = BTreeMap::new();
            for rec in &read_1.records {
                by_client_ip.insert(rec.client_ip, (rec.gateway_id, rec.device_id));
            }
            let (gw, dev1_device) = by_client_ip[&CanonicalIp::from(dev1_ip)];
            let (_, dev2_device) = by_client_ip[&CanonicalIp::from(dev2_ip)];
            let (_, dev3_device) = by_client_ip[&CanonicalIp::from(dev3_ip)];
            let (_, dev4_device) = by_client_ip[&CanonicalIp::from(dev4_ip)];
            let (_, dev5_device) = by_client_ip[&CanonicalIp::from(dev5_ip)];
            let (_, unid_device) = by_client_ip[&CanonicalIp::from(unid_ip)];

            assert_ne!(dev1_device, DeviceId::UNIDENTIFIED);
            assert_ne!(dev2_device, DeviceId::UNIDENTIFIED);
            assert_ne!(dev3_device, DeviceId::UNIDENTIFIED);
            assert_ne!(dev4_device, DeviceId::UNIDENTIFIED);
            assert_ne!(dev5_device, DeviceId::UNIDENTIFIED);
            assert_eq!(unid_device, DeviceId::UNIDENTIFIED);

            let rec_map: BTreeMap<BehaviorGroupKey, _> = eval_1
                .records
                .iter()
                .map(|r| (r.group, r.clone()))
                .collect();

            // Verify Device 5 (Internal) is absent from Internet JSONL records, yet present in ledger.
            assert!(
                !rec_map.contains_key(&BehaviorGroupKey::Device(DeviceGroupKey {
                    gateway_id: gw,
                    device_id: dev5_device,
                    scope: BehaviorScope::Internet,
                })),
                "Internal-scope Device 5 must not emit Internet behavior records"
            );
            assert!(
                actual_ledger
                    .totals
                    .keys()
                    .any(|k| k.device_id == dev5_device && k.scope == BehaviorScope::Internal),
                "Internal-scope Device 5 must reconcile in ledger"
            );

            // Verify Unidentified device emits record with empty rules.
            let unid_dev = &rec_map[&BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: DeviceId::UNIDENTIFIED,
                scope: BehaviorScope::Internet,
            })];
            assert!(unid_dev.rules.is_empty());

            // Device 1: MultiPeerUpload = true on Port, Sustained* = false on Device (only 6 active mins).
            let dev1_port = &rec_map[&BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: gw,
                device_id: dev1_device,
                client_ip: dev1_ip.into(),
                protocol: 6,
                client_port: 51_001,
                scope: BehaviorScope::Internet,
            })];
            assert!(dev1_port.rules[&BehaviorRuleId::MultiPeerUpload].hit);
            assert_eq!(dev1_port.features.distinct_remote_ips, 520);
            assert_eq!(dev1_port.features.bidirectional_peers, 1);
            let dev1_dev = &rec_map[&BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: dev1_device,
                scope: BehaviorScope::Internet,
            })];
            assert!(!dev1_dev.rules[&BehaviorRuleId::SustainedUpload].hit);
            assert!(!dev1_dev.rules[&BehaviorRuleId::SustainedDownload].hit);

            // Device 2: SustainedUpload = true (Upload + Unspecified = 81 MB, 9 active mins, COW applied).
            let dev2_dev = &rec_map[&BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: dev2_device,
                scope: BehaviorScope::Internet,
            })];
            assert!(dev2_dev.rules[&BehaviorRuleId::SustainedUpload].hit);
            assert!(!dev2_dev.rules[&BehaviorRuleId::SustainedDownload].hit);
            assert_eq!(dev2_dev.features.upload_bytes, 81_000_000);
            assert_eq!(dev2_dev.features.download_bytes, 4_500_000);
            assert_eq!(dev2_dev.features.active_upload_minutes, 9);
            // COW reclassification turned the 63 MB Peer 1 Upload session known; only Unspecified (18 MB)
            // + Download (4.5 MB) = 22.5 MB remain unknown.
            assert_eq!(
                dev2_dev.features.unknown_bytes, 22_500_000,
                "COW reclassification must update cold attribution without double counting"
            );
            let dev2_port = &rec_map[&BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: gw,
                device_id: dev2_device,
                client_ip: dev2_ip.into(),
                protocol: 6,
                client_port: 51_002,
                scope: BehaviorScope::Internet,
            })];
            assert!(!dev2_port.rules[&BehaviorRuleId::MultiPeerUpload].hit);

            // Device 3: SustainedDownload = true (90 MB down, 9 active mins).
            let dev3_dev = &rec_map[&BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: dev3_device,
                scope: BehaviorScope::Internet,
            })];
            assert!(!dev3_dev.rules[&BehaviorRuleId::SustainedUpload].hit);
            assert!(dev3_dev.rules[&BehaviorRuleId::SustainedDownload].hit);
            assert_eq!(dev3_dev.features.download_bytes, 90_000_000);
            assert_eq!(dev3_dev.features.active_download_minutes, 9);
            let dev3_port = &rec_map[&BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: gw,
                device_id: dev3_device,
                client_ip: dev3_ip.into(),
                protocol: 6,
                client_port: 51_003,
                scope: BehaviorScope::Internet,
            })];
            assert!(!dev3_port.rules[&BehaviorRuleId::MultiPeerUpload].hit);

            // Device 4: High-fanout low-byte browsing negative (600 peers, all rules false).
            let dev4_port = &rec_map[&BehaviorGroupKey::Port(PortGroupKey {
                gateway_id: gw,
                device_id: dev4_device,
                client_ip: dev4_ip.into(),
                protocol: 6,
                client_port: 51_004,
                scope: BehaviorScope::Internet,
            })];
            assert_eq!(dev4_port.features.distinct_remote_ips, 600);
            assert!(!dev4_port.rules[&BehaviorRuleId::MultiPeerUpload].hit);
            let dev4_dev = &rec_map[&BehaviorGroupKey::Device(DeviceGroupKey {
                gateway_id: gw,
                device_id: dev4_device,
                scope: BehaviorScope::Internet,
            })];
            assert!(!dev4_dev.rules[&BehaviorRuleId::SustainedUpload].hit);
            assert!(!dev4_dev.rules[&BehaviorRuleId::SustainedDownload].hit);
        } else {
            // Default config requires 600_000 ms (10m); 5m and 30m must emit empty rule maps.
            assert!(
                !eval_1.records.is_empty(),
                "{label}: expected Internet feature records"
            );
            for rec in &eval_1.records {
                assert!(
                    rec.rules.is_empty(),
                    "{label}: expected empty rules map on non-10m window"
                );
            }
        }
    }
}
