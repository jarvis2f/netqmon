//! Executable Hard Gate evaluators (HG-1 through HG-9).
//!
//! Every check compares backend behavior against the independent `OracleModel`
//! and emits structured `OracleMismatch` records containing fixture, dimension,
//! expected value, actual value, and defect location hint.

use netqmon_storage::PersistDisposition;

use crate::fixtures::{
    f1_short_flows_and_zero_byte_lifecycle, f2_long_flow_across_correction_window,
    f3_high_rate_five_tuple_port_reuse, f4_out_of_order_late_duplicate_and_boot_restart,
    f5_crash_recovery_before_checkpoint, f6_shared_cdn_ip_multi_domain,
    f7_unknown_vs_protocol_orthogonal, f8_ipv6_multi_addr_and_internal_scope,
    f9_late_evidence_and_cross_retention_transfer,
};
use crate::harness::OracleHarness;
use crate::model::{
    BASE_ALIGNED_MS, CanonicalBatch, CanonicalFlowDelta, DAY_MS, DirectionKind,
    EvidenceAttribution, HOUR_MS, LifecycleKind, MINUTE_MS, OracleEvent, OracleMismatch,
    OracleModel, OracleRetentionPolicy, OracleScenario, ScopeKind,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateStatus {
    Pass,
    Fail,
    PendingP05,
}

impl GateStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::PendingP05 => "PENDING-P05",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GateCheckReport {
    pub gate: &'static str,
    pub subcheck: &'static str,
    pub fixture: &'static str,
    pub status: GateStatus,
    pub summary: String,
    pub mismatches: Vec<OracleMismatch>,
}

fn run_scenario<H: OracleHarness>(scenario: &OracleScenario) -> (OracleModel, H) {
    let oracle = OracleModel::evaluate(scenario);
    let mut harness = H::new(scenario.use_disk_storage);
    harness.replay_scenario(scenario);
    (oracle, harness)
}

fn mismatch(
    gate: &'static str,
    fixture: &'static str,
    dimension: impl Into<String>,
    expected: impl Into<String>,
    actual: impl Into<String>,
    hint: impl Into<String>,
) -> OracleMismatch {
    OracleMismatch {
        gate,
        fixture,
        dimension: dimension.into(),
        expected: expected.into(),
        actual: actual.into(),
        hint: hint.into(),
    }
}

/// HG-1 (Part A): Byte & packet global conservation across rollup tables & flow_sessions
/// for short (<5m) ended flows in F1.
#[must_use]
pub fn check_hg1_short_flow_conservation<H: OracleHarness>() -> GateCheckReport {
    let scenario = f1_short_flows_and_zero_byte_lifecycle();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let expected = oracle.total_counters();
    let mut mismatches = Vec::new();

    for table in [
        "traffic_total_minute",
        "traffic_scope_minute",
        "traffic_scope_total_minute",
        "traffic_application_minute",
        "traffic_domain_minute",
        "traffic_destination_minute",
    ] {
        let actual = harness.sum_table(table);
        if actual.any_negative {
            mismatches.push(mismatch(
                "HG-1",
                scenario.name,
                format!("{table}.non_negative"),
                "all counters >= 0",
                "negative counter detected",
                "crates/storage/src/lib.rs:3731-3841",
            ));
        }
        if actual.upload_bytes != expected.upload_bytes as i128
            || actual.download_bytes != expected.download_bytes as i128
            || actual.packets != expected.packets as i128
        {
            mismatches.push(mismatch(
                "HG-1",
                scenario.name,
                format!("{table}.bytes_packets"),
                format!(
                    "upload={}, download={}, packets={}",
                    expected.upload_bytes, expected.download_bytes, expected.packets
                ),
                format!(
                    "upload={}, download={}, packets={}",
                    actual.upload_bytes, actual.download_bytes, actual.packets
                ),
                "crates/storage/src/lib.rs:3731-3841 persist_minute_rollups",
            ));
        }
    }

    let sessions = harness.sum_flow_sessions();
    if sessions.total_bytes() != expected.total_bytes() as i128
        || sessions.packets != expected.packets as i128
        || sessions.row_count != i64::try_from(expected.unique_flows).unwrap_or(i64::MAX)
    {
        mismatches.push(mismatch(
            "HG-1",
            scenario.name,
            "flow_sessions.conservation",
            format!(
                "total_bytes={}, packets={}, sessions={}",
                expected.total_bytes(),
                expected.packets,
                expected.unique_flows
            ),
            format!(
                "total_bytes={}, packets={}, sessions={}",
                sessions.total_bytes(),
                sessions.packets,
                sessions.row_count
            ),
            "crates/storage/src/lib.rs:4298-4306 write_flow_session",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-1",
        subcheck: "short_flow_conservation",
        fixture: scenario.name,
        status,
        summary: format!(
            "F1 byte/packet parity across 6 rollup tables + 1,000 flow_sessions ({} bytes)",
            expected.total_bytes()
        ),
        mismatches,
    }
}

/// HG-1 (Part B): Event-time window conservation on late batches (F4) and
/// pre-checkpoint crash recovery conservation between rollups and flow_sessions (F5).
#[must_use]
pub fn check_hg1_late_window_and_crash_checkpoint<H: OracleHarness>() -> GateCheckReport {
    let mut mismatches = Vec::new();

    // F4: batch seq=4 occurred at T0+3m (event time) but sent_at = T0+42m.
    // Querying [T0, T0+10m) must find identical bytes in rollup and flow_sessions.
    let f4 = f4_out_of_order_late_duplicate_and_boot_restart();
    let (oracle_f4, harness_f4) = run_scenario::<H>(&f4);
    let win_from = BASE_ALIGNED_MS;
    let win_to = BASE_ALIGNED_MS + 10 * MINUTE_MS;
    let expected_win = oracle_f4.event_time_bytes_in_window(win_from, win_to);
    let rollup_win: i128 = harness_f4
        .total_traffic_bytes(win_from, win_to)
        .into_iter()
        .sum();
    let session_win = harness_f4.session_bytes_by_last_seen(win_from, win_to);
    if rollup_win != expected_win as i128 || rollup_win != session_win {
        mismatches.push(mismatch(
            "HG-1",
            f4.name,
            "event_time_window_[T0,T0+10m)",
            format!("rollup==flow_sessions=={expected_win}"),
            format!("rollup={rollup_win}, flow_sessions={session_win}"),
            "crates/storage/src/lib.rs:3740 buckets rollups by batch.sent_at instead of event time while flow_sessions uses last_seen_at",
        ));
    }

    // F5: Check immediately after crash restart (before seq=2) whether flow_sessions
    // matches persisted rollups for an active flow <5m FLOW_CHECKPOINT_MS.
    let f5 = f5_crash_recovery_before_checkpoint();
    let mut pre_crash_events = f5.events.clone();
    pre_crash_events.truncate(2); // IngestBatch(b1) + SimulateCrashRestart
    let pre_crash = OracleScenario {
        events: pre_crash_events,
        ..f5.clone()
    };
    let (oracle_f5, harness_f5) = run_scenario::<H>(&pre_crash);
    let exp_f5 = oracle_f5.total_counters().total_bytes() as i128;
    let rollup_f5 = harness_f5.sum_table("traffic_total_minute").total_bytes();
    let sess_f5 = harness_f5.sum_flow_sessions().total_bytes();
    if rollup_f5 != exp_f5 || sess_f5 != exp_f5 {
        mismatches.push(mismatch(
            "HG-1",
            f5.name,
            "crash_recovery_pre_checkpoint_flow_sessions",
            format!("rollup==flow_sessions=={exp_f5}"),
            format!("rollup={rollup_f5}, flow_sessions={sess_f5}"),
            "crates/storage/src/lib.rs:4295-4306 defers flow_sessions write until 5m FLOW_CHECKPOINT_MS or Ended; crash before 5m leaves rollups ahead of flow_sessions",
        ));
    }

    // Also verify post-restart continuation (full F5) keeps total continuous = 15,000.
    let (oracle_f5_full, harness_f5_full) = run_scenario::<H>(&f5);
    let exp_full = oracle_f5_full.total_counters().total_bytes() as i128;
    let sess_full = harness_f5_full.sum_flow_sessions().total_bytes();
    if sess_full != exp_full {
        mismatches.push(mismatch(
            "HG-1",
            f5.name,
            "crash_recovery_post_continuation_bytes",
            exp_full.to_string(),
            sess_full.to_string(),
            "crates/storage/src/attribution/pending.rs:216-249 restore_active",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-1",
        subcheck: "late_window_and_crash_checkpoint",
        fixture: "F4+F5",
        status,
        summary: "Event-time window alignment (F4) & pre-5m crash checkpoint parity (F5)"
            .to_owned(),
        mismatches,
    }
}

/// HG-2: Zero-byte lifecycle control messages & unique flow count semantics (F1 & F2).
#[must_use]
pub fn check_hg2_zero_byte_and_flow_count<H: OracleHarness>() -> GateCheckReport {
    let scenario = f1_short_flows_and_zero_byte_lifecycle();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let expected = oracle.total_counters();
    let mut mismatches = Vec::new();

    // F1 injects 250 zero-byte Ended control deltas on top of 1,000 non-zero flows (1,250 raw deltas).
    let actual_total = harness.sum_table("traffic_total_minute");
    if actual_total.flow_count != i128::try_from(expected.unique_flows).unwrap() {
        mismatches.push(mismatch(
            "HG-2",
            scenario.name,
            "traffic_total_minute.flow_count",
            format!(
                "{} (unique flows, excluding {} zero-byte lifecycle deltas)",
                expected.unique_flows,
                expected.raw_deltas - expected.non_zero_deltas
            ),
            format!("{} (raw FlowDelta count)", actual_total.flow_count),
            "crates/storage/src/lib.rs:4084,4175 increments flow_count=1 for every FlowDelta including zero-byte Ended/Idle/Active events",
        ));
    }

    // Also check F2: 1 unique long flow sending 95 deltas across 95 minutes.
    let f2 = f2_long_flow_across_correction_window();
    let (oracle_f2, harness_f2) = run_scenario::<H>(&f2);
    let exp_f2 = oracle_f2.total_counters();
    let act_f2 = harness_f2.session_count_for_gate();
    if act_f2 != i128::try_from(exp_f2.unique_flows).unwrap() {
        mismatches.push(mismatch(
            "HG-2",
            f2.name,
            "long_flow.flow_count",
            format!("{} unique flow", exp_f2.unique_flows),
            format!("{} (counted every minute delta as a new flow)", act_f2),
            "crates/storage/src/lib.rs:3731-3841,4084 accumulates +1 flow_count per batch delta",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-2",
        subcheck: "zero_byte_control_and_unique_flow_count",
        fixture: "F1+F2",
        status,
        summary: format!(
            "F1 traffic deltas expected={}, actual={} ({} zero-byte lifecycle controls in fixture); F2 unique sessions expected={}, actual={act_f2}",
            expected.unique_flows,
            actual_total.flow_count,
            expected.raw_deltas - expected.non_zero_deltas,
            exp_f2.unique_flows,
        ),
        mismatches,
    }
}

/// HG-3 (Part A): Batch idempotency deduplication `(gateway_id, boot_id, sequence)` +
/// out-of-order delivery + boot_id restart sequence reset (F4).
#[must_use]
pub fn check_hg3_dedup_ooo_and_boot_restart<H: OracleHarness>() -> GateCheckReport {
    let scenario = f4_out_of_order_late_duplicate_and_boot_restart();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let expected = oracle.total_counters();
    let mut mismatches = Vec::new();

    let dup_count = harness
        .dispositions()
        .iter()
        .filter(|(_, _, d)| *d == PersistDisposition::Duplicate)
        .count();
    if dup_count != oracle.duplicate_batches {
        mismatches.push(mismatch(
            "HG-3",
            scenario.name,
            "duplicate_disposition_count",
            oracle.duplicate_batches.to_string(),
            dup_count.to_string(),
            "crates/storage/src/lib.rs:1278-1291 ingest_batches INSERT OR IGNORE",
        ));
    }

    let actual_total = harness.sum_table("traffic_total_minute");
    if actual_total.total_bytes() != expected.total_bytes() as i128 {
        mismatches.push(mismatch(
            "HG-3",
            scenario.name,
            "total_bytes_after_ooo_dup_reboot",
            expected.total_bytes().to_string(),
            actual_total.total_bytes().to_string(),
            "crates/storage/src/lib.rs:1278-1291",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-3",
        subcheck: "dedup_ooo_boot_restart",
        fixture: scenario.name,
        status,
        summary: format!(
            "3x dup seq=2 ({dup_count} rejected), OOO seq=3->2, boot restart seq=1; total={}B",
            expected.total_bytes()
        ),
        mismatches,
    }
}

/// HG-3 (Part B): Replay after retention expires `ingest_batches` (> minute_days).
#[must_use]
pub fn check_hg3_post_retention_replay_dedup<H: OracleHarness>() -> GateCheckReport {
    let mut scenario = f4_out_of_order_late_duplicate_and_boot_restart();
    let replay_batch = match scenario.events.first().cloned() {
        Some(OracleEvent::IngestBatch(b)) => b,
        _ => unreachable!(),
    };
    let future_now = BASE_ALIGNED_MS + 35 * DAY_MS;
    scenario.events.push(OracleEvent::RunRetention {
        now_ms: future_now,
        policy: crate::model::OracleRetentionPolicy::default(),
    });
    if H::EXCLUSIVE_TIERS {
        let (oracle, mut harness) = run_scenario::<H>(&scenario);
        harness.apply_event(&OracleEvent::SimulateCrashRestart);
        let minute = harness.sum_table("traffic_total_minute").total_bytes();
        let total = |harness: &H| {
            [
                "traffic_total_minute",
                "traffic_total_hour",
                "traffic_total_day",
            ]
            .into_iter()
            .map(|table| harness.sum_table(table).total_bytes())
            .sum::<i128>()
        };
        let before = total(&harness);
        let mut replay_batch = replay_batch;
        replay_batch.received_at = future_now;
        harness.apply_event(&OracleEvent::IngestBatch(replay_batch));
        let added = total(&harness) - before;
        let disposition = harness.dispositions().last().expect("F4 replay").2;
        let expected = oracle.total_counters().total_bytes() as i128;
        let summary = format!(
            "DEF-3: day-35 retention and reopen left {minute}B in minute, {before}B retained; replay {disposition:?}, {added:+}B"
        );
        let passed = disposition == PersistDisposition::Duplicate
            && added == 0
            && minute == 0
            && before == expected
            && expected > 0;
        let mismatches = if passed {
            vec![]
        } else {
            vec![mismatch(
                "HG-3",
                scenario.name,
                "post_retention_replay_dedup",
                format!("minute=0B, retained={expected}B, Duplicate, +0B"),
                summary.clone(),
                "traffic retention and journal-backed dedup",
            )]
        };
        return GateCheckReport {
            gate: "HG-3",
            subcheck: "post_retention_replay_dedup",
            fixture: scenario.name,
            status: if passed {
                GateStatus::Pass
            } else {
                GateStatus::Fail
            },
            summary,
            mismatches,
        };
    }
    scenario.events.push(OracleEvent::IngestBatch(replay_batch));

    let (oracle, harness) = run_scenario::<H>(&scenario);
    let expected = oracle.total_counters();
    let actual_sessions = harness.sum_flow_sessions();
    let mut mismatches = Vec::new();
    let last_disp = harness.dispositions().last().map(|d| d.2);
    if last_disp != Some(PersistDisposition::Duplicate) {
        mismatches.push(mismatch(
            "HG-3",
            scenario.name,
            "post_retention_replay_dedup",
            "PersistDisposition::Duplicate (0 bytes added)",
            format!(
                "{last_disp:?} (ingest_batches pruned after 30d minute_days; oracle total={}, sessions={})",
                expected.total_bytes(),
                actual_sessions.total_bytes()
            ),
            "crates/storage/src/lib.rs:1713-1718 deletes ingest_batches at minute_days, dropping idempotency for delayed/replayed batches",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-3",
        subcheck: "post_retention_replay_dedup",
        fixture: scenario.name,
        status,
        summary: "Replay of already-ACKed batch after 35-day retention pass".to_owned(),
        mismatches,
    }
}

/// HG-4: High-rate 5-tuple port reuse must produce 3 isolated sessions with zero cross-contamination (F3).
#[must_use]
pub fn check_hg4_five_tuple_reuse<H: OracleHarness>() -> GateCheckReport {
    let scenario = f3_high_rate_five_tuple_port_reuse();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let actual_sessions = harness.flow_sessions();
    let mut mismatches = Vec::new();

    if actual_sessions.len() != oracle.sessions.len() {
        mismatches.push(mismatch(
            "HG-4",
            scenario.name,
            "flow_sessions.count",
            format!("{} distinct sessions (A, B, C)", oracle.sessions.len()),
            format!("{} sessions", actual_sessions.len()),
            "crates/storage/src/lib.rs:4518-4527 FlowKey omits started_at & policy_flow_id, causing Flow C to merge into active Flow B",
        ));
    } else {
        for ((key, exp), act) in oracle.sessions.iter().zip(actual_sessions.iter()) {
            let exp_bytes = exp.total_bytes() as i128;
            let act_bytes = i128::from(act.upload_bytes) + i128::from(act.download_bytes);
            if act.started_at != i64::try_from(key.started_at).unwrap()
                || act_bytes != exp_bytes
                || act.application_id != exp.final_attribution.application_id
            {
                mismatches.push(mismatch(
                    "HG-4",
                    scenario.name,
                    format!("session@{}", key.started_at),
                    format!(
                        "bytes={exp_bytes}, app={}",
                        exp.final_attribution.application_id
                    ),
                    format!("bytes={act_bytes}, app={}", act.application_id),
                    "crates/storage/src/attribution.rs:513-523 reclassify_sqlite matches by tuple + [first-1,last+1] overlap instead of started_at/policy_flow_id",
                ));
            }
        }
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-4",
        subcheck: "five_tuple_port_reuse_isolation",
        fixture: scenario.name,
        status,
        summary: "3 adjacent flows on identical 5-tuple with delayed End and selective reclassify"
            .to_owned(),
        mismatches,
    }
}

/// HG-5 (Part A): Progressive + 3x idempotent reclassification within correction window (F9 Part A).
#[must_use]
pub fn check_hg5_idempotent_reclassify<H: OracleHarness>() -> GateCheckReport {
    let f9 = f9_late_evidence_and_cross_retention_transfer();
    // Run only Part A events (recent flow + its 5 reclassifications)
    let part_a = OracleScenario {
        id: "F9-A",
        name: "F9_part_a_progressive_idempotent_reclassify",
        description: "Recent flow Unknown -> DNS -> SNI -> 3x Manual reclassify",
        use_disk_storage: false,
        events: vec![
            f9.events[0].clone(),
            f9.events[4].clone(),
            f9.events[5].clone(),
            f9.events[6].clone(),
            f9.events[7].clone(),
            f9.events[8].clone(),
        ],
    };
    let (oracle, harness) = run_scenario::<H>(&part_a);
    let mut mismatches = Vec::new();

    let exp_apps = oracle.bytes_by_application();
    let act_apps = harness.bytes_by_application("traffic_application_minute", None);
    let act_total = harness.sum_table("traffic_application_minute");
    if act_total.any_negative {
        mismatches.push(mismatch(
            "HG-5",
            part_a.name,
            "traffic_application_minute.non_negative",
            "all >= 0",
            "negative count",
            "crates/storage/src/attribution.rs:418-496",
        ));
    }
    let exp_yt = *exp_apps.get("youtube").unwrap_or(&0) as i128;
    let act_yt = *act_apps.get("youtube").unwrap_or(&0);
    let total_act = act_total.total_bytes();
    if act_yt != exp_yt || total_act != exp_yt {
        mismatches.push(mismatch(
            "HG-5",
            part_a.name,
            "traffic_application_minute.pairwise_transfer",
            format!("youtube={exp_yt}, total={exp_yt}"),
            format!("youtube={act_yt}, total={total_act}, map={act_apps:?}"),
            "crates/storage/src/attribution.rs:223-387 reassign",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-5",
        subcheck: "progressive_idempotent_reclassify",
        fixture: part_a.name,
        status,
        summary: format!("Unknown->DNS->SNI->3x Manual within 30m window conserved {exp_yt}B"),
        mismatches,
    }
}

/// HG-5 (Part B): Long flow >30m correction window truncation (F2) and cross-retention
/// minute-expired / hour-existing ghost rollback in `attribution::transfer` (F9 Part B).
#[must_use]
pub fn check_hg5_long_flow_and_cross_retention_transfer<H: OracleHarness>() -> GateCheckReport {
    let mut mismatches = Vec::new();

    // F2: 95-minute flow reclassified at minute 45; minutes 0..14 expired 30m window.
    let f2 = f2_long_flow_across_correction_window();
    let (oracle_f2, harness_f2) = run_scenario::<H>(&f2);
    let exp_f2 = oracle_f2.bytes_by_application();
    let act_f2_apps = harness_f2.bytes_by_application("traffic_application_minute", None);
    let exp_yt_f2 = *exp_f2.get("youtube").unwrap_or(&0) as i128;
    let act_yt_f2 = *act_f2_apps.get("youtube").unwrap_or(&0);
    if act_yt_f2 != exp_yt_f2 {
        mismatches.push(mismatch(
            "HG-5",
            f2.name,
            "traffic_application_minute.youtube_bytes",
            format!("youtube={exp_yt_f2} (100% of 95m flow)"),
            format!("youtube={act_yt_f2}, breakdown={act_f2_apps:?}"),
            "crates/storage/src/attribution/pending.rs:10 CORRECTION_WINDOW_MS=30m truncates early minute contributions in attribution::reassign (attribution.rs:260)",
        ));
    }

    // F9 Part B: evidence corrects an already retained hour bucket.
    let f9 = f9_late_evidence_and_cross_retention_transfer();
    let (oracle_f9, harness_f9) = run_scenario::<H>(&f9);
    let table = "traffic_application_hour";
    let two_days_ago = BASE_ALIGNED_MS + 8 * DAY_MS;
    let bucket = i64::try_from((two_days_ago / HOUR_MS) * HOUR_MS).unwrap();
    let act_apps = harness_f9.bytes_by_application(table, Some(bucket));
    let act_table = harness_f9.sum_table(table);
    let exp_cross_yt = 40_000_i128;
    let act_cross_yt = *act_apps.get("youtube").unwrap_or(&0);
    let act_bucket_bytes: i128 = act_apps.values().sum();
    if act_table.any_negative
        || act_cross_yt != exp_cross_yt
        || (H::EXCLUSIVE_TIERS && act_bucket_bytes != exp_cross_yt)
    {
        mismatches.push(mismatch(
            "HG-5",
            f9.name,
            format!("{table}.late_evidence_transfer"),
            format!("youtube={exp_cross_yt}, negative=false"),
            format!(
                "youtube={act_cross_yt}, any_negative={}, bucket_map={act_apps:?}, oracle_total={}",
                act_table.any_negative,
                oracle_f9.total_counters().total_bytes()
            ),
            "crates/storage/src/attribution.rs:438-492 transfer() skips minute (no pending trigger) when minute is expired, yet still writes (+old,-new) into hour_pending causing ghost rollback on next rollup",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-5",
        subcheck: "long_flow_and_cross_retention_transfer",
        fixture: "F2+F9",
        status,
        summary: if H::EXCLUSIVE_TIERS {
            format!(
                "DEF-5: F2 expected/actual YouTube {exp_yt_f2}/{act_yt_f2}B; F9 retained hour expected YouTube/total {exp_cross_yt}/{exp_cross_yt}B, actual {act_cross_yt}/{act_bucket_bytes}B, negative={}",
                act_table.any_negative,
            )
        } else {
            "95m flow >30m correction window (F2) & cross-retention hour transfer (F9)".to_owned()
        },
        mismatches,
    }
}

/// HG-6 (Part A): SQLite minute -> hour -> day rollup conservation before retention (F2).
#[must_use]
pub fn check_hg6_sqlite_tier_rollup_conservation<H: OracleHarness>() -> GateCheckReport {
    let f2 = f2_long_flow_across_correction_window();
    let (oracle, mut harness) = run_scenario::<H>(&f2);
    let exp_total = oracle.total_counters().total_bytes() as i128;
    if H::EXCLUSIVE_TIERS {
        let policy = OracleRetentionPolicy {
            minute_days: 1,
            hour_days: 2,
            ..OracleRetentionPolicy::default()
        };
        let mut mismatches = Vec::new();
        let mut observed = Vec::new();
        let tables = [
            "traffic_total_minute",
            "traffic_total_hour",
            "traffic_total_day",
        ];
        for (owner, now_ms) in [
            None,
            Some(BASE_ALIGNED_MS + DAY_MS + 2 * HOUR_MS),
            Some(BASE_ALIGNED_MS + 3 * DAY_MS),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(now_ms) = now_ms {
                harness.apply_event(&OracleEvent::RunRetention { now_ms, policy });
            }
            let bytes = tables.map(|table| harness.sum_table(table).total_bytes());
            let mut expected = [0; 3];
            expected[owner] = exp_total;
            if bytes != expected {
                mismatches.push(mismatch(
                    "HG-6",
                    f2.name,
                    tables[owner],
                    format!("{expected:?}"),
                    format!("{bytes:?}"),
                    "Exclusive tier conservation",
                ));
            }
            observed.push(bytes);
        }
        return GateCheckReport {
            gate: "HG-6",
            subcheck: "sqlite_tier_rollup_conservation",
            fixture: f2.name,
            status: if mismatches.is_empty() {
                GateStatus::Pass
            } else {
                GateStatus::Fail
            },
            summary: format!(
                "F2 expected {exp_total}B per owning tier; minute/hour/day totals across three passes {observed:?}"
            ),
            mismatches,
        };
    }
    let mut mismatches = Vec::new();

    for table in [
        "traffic_total_minute",
        "traffic_total_hour",
        "traffic_total_day",
        "traffic_application_hour",
        "traffic_application_day",
        "traffic_domain_hour",
        "traffic_domain_day",
    ] {
        let act = harness.sum_table(table).total_bytes();
        if act != exp_total {
            mismatches.push(mismatch(
                "HG-6",
                f2.name,
                format!("{table}.total_bytes"),
                exp_total.to_string(),
                act.to_string(),
                "crates/storage/src/lib.rs:1481-1634 roll_up_hour_and_day",
            ));
        }
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-6",
        subcheck: "sqlite_tier_rollup_conservation",
        fixture: f2.name,
        status,
        summary: format!(
            "SQLite minute->hour->day materialization conserves {exp_total}B across tiers"
        ),
        mismatches,
    }
}

/// HG-6 (Part B): Historical readability via `SqliteStorage::query_total_traffic` after
/// minute tier expires while hour/day tiers remain intact.
#[must_use]
pub fn check_hg6_historical_read_after_minute_retention<H: OracleHarness>() -> GateCheckReport {
    let f9 = f9_late_evidence_and_cross_retention_transfer();
    let (oracle, harness) = run_scenario::<H>(&f9);
    let win_from = BASE_ALIGNED_MS + 8 * DAY_MS;
    let win_to = win_from + DAY_MS;
    let queried_bytes: i128 = harness
        .total_traffic_bytes(win_from, win_to)
        .into_iter()
        .sum();
    let hour_table_bytes = harness.hour_table_bytes(win_from, win_to);

    let mut mismatches = Vec::new();
    let mut summary =
        "Querying 2-day-old window after 1-day minute retention must route to hour/day tier"
            .to_owned();
    if H::EXCLUSIVE_TIERS {
        let expected = oracle.event_time_bytes_in_window(win_from, win_to);
        // The recent control flow is the only contribution expected in minute.
        let minute = harness.sum_table("traffic_total_minute").total_bytes();
        let expected_minute = oracle.total_counters().total_bytes() as i128 - expected as i128;
        summary = format!(
            "DEF-6: F9 historical window expected {expected}B, retained hour={hour_table_bytes}B, routed={queried_bytes}B; recent minute={minute}B"
        );
        if expected == 0
            || queried_bytes != expected as i128
            || hour_table_bytes != queried_bytes
            || minute != expected_minute
        {
            mismatches.push(mismatch("HG-6", f9.name, "query_total_traffic.historical_hour_routing",
                format!("retained hour={expected}B, routed={expected}B, recent minute={expected_minute}B"),
                summary.clone(), "Hour routing after minute retention"));
        }
    } else if hour_table_bytes > 0 && queried_bytes != hour_table_bytes {
        mismatches.push(mismatch(
            "HG-6",
            f9.name,
            "query_total_traffic.historical_hour_routing",
            format!("{hour_table_bytes} (from retained hour/day tier)"),
            format!("{queried_bytes} (empty because minute tier expired)"),
            "crates/storage/src/lib.rs:2257-2278 query_total_traffic (and collector query_api.rs) only reads *_minute, ignoring *_hour/*_day",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-6",
        subcheck: "historical_read_after_minute_retention",
        fixture: f9.name,
        status,
        summary,
        mismatches,
    }
}

/// HG-6 (Part C): Rust columnar routing across HotMinute, ColdMinute, Hour, and Day
/// tiers plus 5-minute `chart_bucket_ms` alignment and transition clipping (F2+F9+4-tier).
#[must_use]
pub fn check_hg6_rust_parquet_1m_5m_1h_1d_routing<H: OracleHarness>() -> GateCheckReport {
    let mut mismatches = Vec::new();
    let five_min = i64::try_from(5 * MINUTE_MS).unwrap();
    let minute_ms = i32::try_from(MINUTE_MS).unwrap();
    let hour_ms = i32::try_from(HOUR_MS).unwrap();
    let day_ms = i32::try_from(DAY_MS).unwrap();

    // 1) F2: 95m flow routes through 19x 5m buckets -> 2x 1h buckets -> 1x 1d bucket.
    let f2 = f2_long_flow_across_correction_window();
    let (oracle_f2, mut harness_f2) = run_scenario::<H>(&f2);
    let exp_f2 = oracle_f2.total_counters().total_bytes() as i128;
    let f2_end = BASE_ALIGNED_MS + 95 * MINUTE_MS;

    let f2_min = harness_f2.observe_tier_routing(BASE_ALIGNED_MS, f2_end, five_min, None);
    let f2_min_bytes: i128 = f2_min.points.iter().map(|p| p.total_bytes()).sum();
    if f2_min.tiers.iter().map(|t| t.bucket_ms).collect::<Vec<_>>() != vec![minute_ms]
        || f2_min.effective_chart_bucket_ms != five_min
        || f2_min.points.len() != 19
        || f2_min
            .points
            .iter()
            .any(|p| p.chart_start_ms % five_min != 0 || p.total_bytes() != 50_000)
        || f2_min_bytes != exp_f2
    {
        mismatches.push(mismatch(
            "HG-6",
            f2.name,
            "f2_minute_5m_chart_buckets",
            format!("tiers=[1m], chart_bucket=5m, 19x50000B={exp_f2}B"),
            format!("{f2_min:?}"),
            "5m chart_bucket_ms alignment in Minute tier",
        ));
    }

    let f2_policy = OracleRetentionPolicy {
        minute_days: 1,
        hour_days: 2,
        ..OracleRetentionPolicy::default()
    };
    harness_f2.apply_event(&OracleEvent::RunRetention {
        now_ms: BASE_ALIGNED_MS + DAY_MS + 2 * HOUR_MS,
        policy: f2_policy,
    });
    let f2_hour =
        harness_f2.observe_tier_routing(BASE_ALIGNED_MS, f2_end, five_min, Some(minute_ms));
    let f2_hour_bytes: i128 = f2_hour.points.iter().map(|p| p.total_bytes()).sum();
    if f2_hour
        .tiers
        .iter()
        .map(|t| t.bucket_ms)
        .collect::<Vec<_>>()
        != vec![hour_ms]
        || f2_hour.selected_parts == 0
        || f2_hour.effective_chart_bucket_ms != i64::from(hour_ms)
        || f2_hour.points.len() != 2
        || f2_hour.points[0].total_bytes() != 600_000
        || f2_hour.points[1].total_bytes() != 350_000
        || f2_hour_bytes != exp_f2
        || !f2_hour.strict_unaligned_rejected
        || !f2_hour.strict_finer_tier_rejected
    {
        mismatches.push(mismatch(
            "HG-6",
            f2.name,
            "f2_hour_5m_snap_and_alignment",
            format!("tiers=[1h], selected_parts>0, chart_bucket=1h, 600k+350k={exp_f2}B"),
            format!("{f2_hour:?}"),
            "Hour tier routing, 5m->1h chart snap, and strict unaligned rejection",
        ));
    }

    harness_f2.apply_event(&OracleEvent::RunRetention {
        now_ms: BASE_ALIGNED_MS + 3 * DAY_MS,
        policy: f2_policy,
    });
    let f2_day = harness_f2.observe_tier_routing(BASE_ALIGNED_MS, f2_end, five_min, Some(hour_ms));
    let f2_day_bytes: i128 = f2_day.points.iter().map(|p| p.total_bytes()).sum();
    if f2_day.tiers.iter().map(|t| t.bucket_ms).collect::<Vec<_>>() != vec![day_ms]
        || f2_day.selected_parts == 0
        || f2_day.effective_chart_bucket_ms != i64::from(day_ms)
        || f2_day.points.len() != 1
        || f2_day_bytes != exp_f2
        || !f2_day.strict_unaligned_rejected
        || !f2_day.strict_finer_tier_rejected
    {
        mismatches.push(mismatch(
            "HG-6",
            f2.name,
            "f2_day_5m_snap_and_alignment",
            format!("tiers=[1d], selected_parts>0, chart_bucket=1d, total={exp_f2}B"),
            format!("{f2_day:?}"),
            "Day tier routing and 5m->1d chart snap",
        ));
    }

    // 2) F9: mixed Hour + Minute routing across 2-day-old and recent buckets.
    let f9 = f9_late_evidence_and_cross_retention_transfer();
    let (oracle_f9, harness_f9) = run_scenario::<H>(&f9);
    let exp_f9 = oracle_f9.total_counters().total_bytes() as i128;
    let f9_from = BASE_ALIGNED_MS + 8 * DAY_MS;
    let f9_to = BASE_ALIGNED_MS + 10 * DAY_MS + 5 * MINUTE_MS;
    let f9_mixed = harness_f9.observe_tier_routing(f9_from, f9_to, five_min, None);
    let f9_bytes: i128 = f9_mixed.points.iter().map(|p| p.total_bytes()).sum();
    if f9_mixed
        .tiers
        .iter()
        .map(|t| t.bucket_ms)
        .collect::<Vec<_>>()
        != vec![hour_ms, minute_ms]
        || f9_mixed.effective_chart_bucket_ms != i64::from(hour_ms)
        || f9_mixed.selected_parts == 0
        || f9_bytes != exp_f9
    {
        mismatches.push(mismatch(
            "HG-6",
            f9.name,
            "f9_mixed_hour_minute_routing",
            format!("tiers=[1h, 1m], chart_bucket=1h, total={exp_f9}B"),
            format!("{f9_mixed:?}"),
            "Mixed Hour + Minute routing and chart_bucket coarsening",
        ));
    }

    // 3) 4-tier scenario: Day + Hour + ColdMinute (Parquet) + HotMinute (HotAggregator)
    // with 5m chart alignment and Hour->Minute transition clipping.
    let t0 = BASE_ALIGNED_MS;
    let hot_from = t0 + 3 * DAY_MS - 2 * HOUR_MS;
    let four_tier_points = [
        (t0 + HOUR_MS, 10_000_u64),
        (t0 + DAY_MS + 2 * HOUR_MS, 20_000),
        (t0 + 2 * DAY_MS + MINUTE_MS, 15_000),
        (hot_from - 10 * MINUTE_MS, 30_000),
        (hot_from - 7 * MINUTE_MS, 31_000),
        (hot_from - 3 * MINUTE_MS, 32_000),
        (hot_from, 40_000),
        (hot_from + 4 * MINUTE_MS, 41_000),
        (hot_from + 6 * MINUTE_MS, 42_000),
    ];
    let mut events: Vec<OracleEvent> = four_tier_points
        .iter()
        .enumerate()
        .map(|(idx, &(ts, bytes))| {
            let seq = u64::try_from(idx + 1).unwrap();
            OracleEvent::IngestBatch(CanonicalBatch {
                gateway_id: "gw-1".to_owned(),
                boot_id: "boot-4tier".to_owned(),
                sequence: seq,
                sent_at: ts,
                received_at: ts + 10,
                flows: vec![CanonicalFlowDelta {
                    ip_version: 4,
                    protocol: 6,
                    client_ip: vec![10, 0, 10, 2],
                    client_port: 45_000 + u32::try_from(idx).unwrap(),
                    remote_ip: vec![198, 51, 100, 10],
                    remote_port: 443,
                    direction: DirectionKind::Upload,
                    scope: ScopeKind::Internet,
                    upload_bytes: bytes,
                    download_bytes: 0,
                    packets: 2,
                    first_seen_unix_ms: ts,
                    last_seen_unix_ms: ts + 1_000,
                    lifecycle: LifecycleKind::Ended,
                    client_mac: vec![0x02, 0x11, 0x22, 0x33, 0x44, 0x91],
                    policy_flow_id: format!("pf-4t-{seq}"),
                    attribution: EvidenceAttribution::default(),
                }],
                devices: Vec::new(),
                dns: Vec::new(),
            })
        })
        .collect();
    events.push(OracleEvent::RunRetention {
        now_ms: t0 + 3 * DAY_MS,
        policy: OracleRetentionPolicy {
            minute_days: 1,
            hour_days: 2,
            day_days: 0,
            ..OracleRetentionPolicy::default()
        },
    });
    let four_tier_scenario = OracleScenario {
        id: "HG6-4T",
        name: "four_tier_day_hour_coldmin_hotmin",
        description: "Day + Hour + ColdMinute + HotMinute routing with 5m chart alignment",
        use_disk_storage: true,
        events,
    };
    let (oracle_4t, harness_4t) = run_scenario::<H>(&four_tier_scenario);
    let exp_4t = oracle_4t.total_counters().total_bytes() as i128;

    // ColdMinute only: [hot_from - 10m, hot_from) -> selected_parts > 0, 2x 5m buckets.
    let cold_min =
        harness_4t.observe_tier_routing(hot_from - 10 * MINUTE_MS, hot_from, five_min, None);
    let cold_pairs: Vec<(i64, i128)> = cold_min
        .points
        .iter()
        .map(|p| (p.chart_start_ms, p.total_bytes()))
        .collect();
    let exp_cold_pairs = vec![
        (
            i64::try_from(hot_from - 10 * MINUTE_MS).unwrap(),
            61_000_i128,
        ),
        (
            i64::try_from(hot_from - 5 * MINUTE_MS).unwrap(),
            32_000_i128,
        ),
    ];
    if cold_min
        .tiers
        .iter()
        .map(|t| t.bucket_ms)
        .collect::<Vec<_>>()
        != vec![minute_ms]
        || cold_min.selected_parts == 0
        || cold_min.effective_chart_bucket_ms != five_min
        || cold_pairs != exp_cold_pairs
    {
        mismatches.push(mismatch(
            "HG-6",
            four_tier_scenario.name,
            "cold_minute_5m_routing",
            format!("tiers=[1m], selected_parts>0, pairs={exp_cold_pairs:?}"),
            format!("{cold_min:?}"),
            "ColdMinute Parquet routing and 5m alignment",
        ));
    }

    // HotMinute only: [hot_from, hot_from + 10m) -> selected_parts == 0, 2x 5m buckets.
    let hot_min =
        harness_4t.observe_tier_routing(hot_from, hot_from + 10 * MINUTE_MS, five_min, None);
    let hot_pairs: Vec<(i64, i128)> = hot_min
        .points
        .iter()
        .map(|p| (p.chart_start_ms, p.total_bytes()))
        .collect();
    let exp_hot_pairs = vec![
        (i64::try_from(hot_from).unwrap(), 81_000_i128),
        (
            i64::try_from(hot_from + 5 * MINUTE_MS).unwrap(),
            42_000_i128,
        ),
    ];
    if hot_min
        .tiers
        .iter()
        .map(|t| t.bucket_ms)
        .collect::<Vec<_>>()
        != vec![minute_ms]
        || hot_min.selected_parts != 0
        || hot_min.effective_chart_bucket_ms != five_min
        || hot_pairs != exp_hot_pairs
    {
        mismatches.push(mismatch(
            "HG-6",
            four_tier_scenario.name,
            "hot_minute_5m_routing",
            format!("tiers=[1m], selected_parts==0, pairs={exp_hot_pairs:?}"),
            format!("{hot_min:?}"),
            "HotMinute HotAggregator routing and 5m alignment",
        ));
    }

    // ColdMinute + HotMinute seam: [hot_from - 5m, hot_from + 5m).
    let seam = harness_4t.observe_tier_routing(
        hot_from - 5 * MINUTE_MS,
        hot_from + 5 * MINUTE_MS,
        five_min,
        None,
    );
    let seam_pairs: Vec<(i64, i128)> = seam
        .points
        .iter()
        .map(|p| (p.chart_start_ms, p.total_bytes()))
        .collect();
    let exp_seam_pairs = vec![
        (
            i64::try_from(hot_from - 5 * MINUTE_MS).unwrap(),
            32_000_i128,
        ),
        (i64::try_from(hot_from).unwrap(), 81_000_i128),
    ];
    if seam.tiers.iter().map(|t| t.bucket_ms).collect::<Vec<_>>() != vec![minute_ms]
        || seam.selected_parts == 0
        || seam.effective_chart_bucket_ms != five_min
        || seam_pairs != exp_seam_pairs
    {
        mismatches.push(mismatch(
            "HG-6",
            four_tier_scenario.name,
            "cold_plus_hot_minute_seam",
            format!("tiers=[1m], selected_parts>0, pairs={exp_seam_pairs:?}"),
            format!("{seam:?}"),
            "ColdMinute + HotMinute merge without double counting",
        ));
    }

    // Hour -> ColdMinute transition clip: Minute point cannot cross backward below minute_from.
    let minute_from = i64::try_from(t0 + 2 * DAY_MS).unwrap();
    let clip = harness_4t.observe_tier_routing(
        t0 + 2 * DAY_MS - HOUR_MS,
        t0 + 2 * DAY_MS + 10 * MINUTE_MS,
        five_min,
        None,
    );
    if clip.tiers.iter().map(|t| t.bucket_ms).collect::<Vec<_>>() != vec![hour_ms, minute_ms]
        || clip.effective_chart_bucket_ms != i64::from(hour_ms)
        || clip.points.len() != 1
        || clip.points[0].chart_start_ms != minute_from
        || clip.points[0].total_bytes() != 15_000
    {
        mismatches.push(mismatch(
            "HG-6",
            four_tier_scenario.name,
            "hour_to_minute_transition_clip",
            format!("tiers=[1h, 1m], chart_bucket=1h, point=({minute_from}, 15000)"),
            format!("{clip:?}"),
            "Minute chart point must clip at Hour->Minute transition boundary",
        ));
    }

    // Full 4-zone span across Day + Hour + ColdMinute + HotMinute.
    let full_4t = harness_4t.observe_tier_routing(t0, hot_from + 10 * MINUTE_MS, five_min, None);
    let full_4t_bytes: i128 = full_4t.points.iter().map(|p| p.total_bytes()).sum();
    let exp_routed = vec![
        (day_ms, 10_000_i128),
        (hour_ms, 20_000_i128),
        (minute_ms, 231_000_i128),
    ];
    if full_4t
        .tiers
        .iter()
        .map(|t| t.bucket_ms)
        .collect::<Vec<_>>()
        != vec![day_ms, hour_ms, minute_ms]
        || full_4t.selected_parts == 0
        || full_4t.effective_chart_bucket_ms != i64::from(day_ms)
        || full_4t_bytes != exp_4t
        || full_4t.routed_slice_tiers != exp_routed
    {
        mismatches.push(mismatch(
            "HG-6",
            four_tier_scenario.name,
            "full_four_tier_conservation",
            format!("tiers=[1d,1h,1m], total={exp_4t}B, routed={exp_routed:?}"),
            format!("{full_4t:?}"),
            "Day + Hour + ColdMinute + HotMinute exclusive tier routing",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-6",
        subcheck: "rust_parquet_1m_5m_1h_1d_routing",
        fixture: "F2+F9+4T",
        status,
        summary: format!(
            "Rust columnar routing across Day/Hour/ColdMinute/HotMinute + 5m chart alignment: F2 (19x5m->2x1h->1x1d={exp_f2}B), F9 (1h+1m={exp_f9}B), 4T ({exp_4t}B)"
        ),
        mismatches,
    }
}

/// HG-7: Storage half-open time boundary `[from, to)` semantics (F1).
/// Note: Collector HTTP single-sided `from.zip(to)` bug is in `crates/collector/src/query_api.rs`
/// and noted separately as Collector/P05 scope.
#[must_use]
pub fn check_hg7_storage_half_open_boundaries<H: OracleHarness>() -> GateCheckReport {
    let scenario = f1_short_flows_and_zero_byte_lifecycle();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let mut mismatches = Vec::new();

    // Exact [T0, T0+2m) must include minutes 0 and 1, exclude minute 2.
    let from = BASE_ALIGNED_MS;
    let to = BASE_ALIGNED_MS + 2 * MINUTE_MS;
    let exp = oracle.tier_bucket_bounds(from, to, MINUTE_MS, true);
    assert_eq!(exp.inner, exp.outer, "aligned window has zero tier slack");
    let act: i128 = harness.total_traffic_bytes(from, to).into_iter().sum();
    if act != exp.inner as i128 {
        mismatches.push(mismatch(
            "HG-7",
            scenario.name,
            "query_total_traffic.half_open_[T0,T0+2m)",
            exp.inner.to_string(),
            act.to_string(),
            "crates/storage/src/lib.rs:2262-2266",
        ));
    }

    // Empty/degenerate [T0, T0) must return empty.
    let deg = harness.total_traffic_bytes(from, from);
    if !deg.is_empty() {
        mismatches.push(mismatch(
            "HG-7",
            scenario.name,
            "query_total_traffic.empty_half_open",
            "0 rows".to_owned(),
            format!("{} rows", deg.len()),
            "crates/storage/src/lib.rs:2262-2266",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-7",
        subcheck: "storage_half_open_boundaries",
        fixture: scenario.name,
        status,
        summary: "Storage [from, to) half-open boundary inclusion/exclusion & empty range (Collector HTTP zip() tracked separately)".to_owned(),
        mismatches,
    }
}

/// HG-7 (Part B): Half-open `[from, to)` uniformity across the Destination, Geo,
/// Traffic, and Insight query entry points (F1 + F8).
#[must_use]
pub fn check_hg7_collector_http_query_window_uniformity<H: OracleHarness>() -> GateCheckReport {
    let f1 = f1_short_flows_and_zero_byte_lifecycle();
    let (oracle_f1, harness_f1) = run_scenario::<H>(&f1);
    let mut mismatches = Vec::new();

    let t0 = BASE_ALIGNED_MS;
    let split = t0 + 2 * MINUTE_MS;
    let end = t0 + 5 * MINUTE_MS;

    let left_exp = oracle_f1.event_time_bytes_in_window(t0, split) as i128;
    let right_exp = oracle_f1.event_time_bytes_in_window(split, end) as i128;
    let all_exp = oracle_f1.total_counters().total_bytes() as i128;
    assert!(left_exp > 0 && right_exp > 0);
    assert_eq!(left_exp + right_exp, all_exp);

    let left = harness_f1.observe_endpoint_windows(t0, split, true);
    let right = harness_f1.observe_endpoint_windows(split, end, true);
    let all = harness_f1.observe_endpoint_windows(t0, end, true);

    for (label, obs, exp_bytes, exp_points) in [
        ("[T0,T0+2m)", &left, left_exp, 2usize),
        ("[T0+2m,T0+5m)", &right, right_exp, 3usize),
        ("[T0,T0+5m)", &all, all_exp, 5usize),
    ] {
        for (endpoint, actual) in [
            ("destination", obs.destination_bytes),
            ("geo", obs.geo_bytes),
            ("traffic", obs.traffic_bytes),
            ("insight_minute", obs.insight_minute_bytes),
            ("insight_session", obs.insight_session_bytes),
        ] {
            if actual != exp_bytes {
                mismatches.push(mismatch(
                    "HG-7",
                    f1.name,
                    format!("{endpoint}.{label}"),
                    exp_bytes.to_string(),
                    actual.to_string(),
                    "Destination/Geo/Traffic/Insight [from, to) half-open boundary mismatch",
                ));
            }
        }
        if obs.traffic_point_count != exp_points {
            mismatches.push(mismatch(
                "HG-7",
                f1.name,
                format!("traffic.point_count.{label}"),
                exp_points.to_string(),
                obs.traffic_point_count.to_string(),
                "Traffic chart point count across minute buckets",
            ));
        }
    }

    for (endpoint, sum_lr, total) in [
        (
            "destination",
            left.destination_bytes + right.destination_bytes,
            all.destination_bytes,
        ),
        ("geo", left.geo_bytes + right.geo_bytes, all.geo_bytes),
        (
            "traffic",
            left.traffic_bytes + right.traffic_bytes,
            all.traffic_bytes,
        ),
        (
            "insight_minute",
            left.insight_minute_bytes + right.insight_minute_bytes,
            all.insight_minute_bytes,
        ),
        (
            "insight_session",
            left.insight_session_bytes + right.insight_session_bytes,
            all.insight_session_bytes,
        ),
    ] {
        if sum_lr != total {
            mismatches.push(mismatch(
                "HG-7",
                f1.name,
                format!("{endpoint}.partition_additivity"),
                total.to_string(),
                sum_lr.to_string(),
                "Adjacent half-open windows [T0, T0+2m) + [T0+2m, T0+5m) must sum to [T0, T0+5m)",
            ));
        }
    }

    // Sub-minute overlapping window [T0+30s, T0+90s): minute rollups/insights expand
    // uniformly to overlapping minute buckets [T0, T0+2m), while session scan respects [from, to).
    let sub_from = t0 + 30_000;
    let sub_to = t0 + 90_000;
    let sub = harness_f1.observe_endpoint_windows(sub_from, sub_to, true);
    let exp_sub_sessions = harness_f1.session_bytes_by_last_seen(sub_from, sub_to);
    for (endpoint, actual) in [
        ("destination", sub.destination_bytes),
        ("geo", sub.geo_bytes),
        ("traffic", sub.traffic_bytes),
        ("insight_minute", sub.insight_minute_bytes),
    ] {
        if actual != left_exp {
            mismatches.push(mismatch(
                "HG-7",
                f1.name,
                format!("{endpoint}.overlapping_[T0+30s,T0+90s)"),
                left_exp.to_string(),
                actual.to_string(),
                "Overlapping minute-bucket queries must agree across Destination/Geo/Traffic/Insight",
            ));
        }
    }
    if sub.insight_session_bytes != exp_sub_sessions {
        mismatches.push(mismatch(
            "HG-7",
            f1.name,
            "insight_session.overlapping_[T0+30s,T0+90s)",
            exp_sub_sessions.to_string(),
            sub.insight_session_bytes.to_string(),
            "Insight window_session_records must obey exact [from, to) last_seen_at_ms",
        ));
    }

    // Empty [T0, T0) and reversed [T0+2m, T0) must return empty / rejected cleanly.
    let empty = harness_f1.observe_endpoint_windows(t0, t0, true);
    if empty.destination_bytes != 0
        || empty.destination_total_groups != 0
        || empty.geo_bytes != 0
        || empty.traffic_bytes != 0
        || empty.traffic_point_count != 0
        || empty.insight_minute_bytes != 0
        || empty.insight_minute_rows != 0
        || empty.insight_session_bytes != 0
        || empty.insight_session_rows != 0
    {
        mismatches.push(mismatch(
            "HG-7",
            f1.name,
            "empty_window_[T0,T0)",
            "all 0 bytes and 0 rows".to_owned(),
            format!("{empty:?}"),
            "Degenerate [T0, T0) must return empty across Destination/Geo/Traffic/Insight",
        ));
    }
    let reversed = harness_f1.observe_endpoint_windows(split, t0, true);
    if reversed.destination_bytes != 0
        || reversed.destination_total_groups != 0
        || reversed.geo_bytes != 0
        || reversed.traffic_bytes != 0
        || reversed.traffic_point_count != 0
        || reversed.insight_minute_bytes != 0
        || reversed.insight_minute_rows != 0
        || !reversed.insight_rejected_reversed
        || reversed.insight_session_bytes != 0
        || reversed.insight_session_rows != 0
    {
        mismatches.push(mismatch(
            "HG-7",
            f1.name,
            "reversed_window_[T0+2m,T0)",
            "all 0 bytes/rows and insight_rejected_reversed=true".to_owned(),
            format!("{reversed:?}"),
            "Reversed [T0+2m, T0) must yield empty or invalid-window rejection across Destination/Geo/Traffic/Insight",
        ));
    }

    // Scope isolation uniformity on F8 (Internet vs All).
    let f8 = f8_ipv6_multi_addr_and_internal_scope();
    let (oracle_f8, harness_f8) = run_scenario::<H>(&f8);
    let exp_inet = *oracle_f8
        .bytes_by_scope()
        .get(&ScopeKind::Internet)
        .unwrap_or(&0) as i128;
    let exp_all_f8 = oracle_f8.total_counters().total_bytes() as i128;
    let f8_inet = harness_f8.observe_endpoint_windows(t0, t0 + MINUTE_MS, true);
    let f8_all = harness_f8.observe_endpoint_windows(t0, t0 + MINUTE_MS, false);
    for (endpoint, actual) in [
        ("destination.internet", f8_inet.destination_bytes),
        ("geo.internet", f8_inet.geo_bytes),
        ("traffic.internet", f8_inet.traffic_bytes),
        ("insight_session.internet", f8_inet.insight_session_bytes),
    ] {
        if actual != exp_inet {
            mismatches.push(mismatch(
                "HG-7",
                f8.name,
                endpoint,
                exp_inet.to_string(),
                actual.to_string(),
                "Internet-scoped Destination/Geo/Traffic/Insight must exclude Internal scope",
            ));
        }
    }
    for (endpoint, actual) in [
        ("destination.all", f8_all.destination_bytes),
        ("geo.all", f8_all.geo_bytes),
        ("traffic.all", f8_all.traffic_bytes),
        ("insight_minute.all", f8_all.insight_minute_bytes),
        ("insight_session.all", f8_all.insight_session_bytes),
    ] {
        if actual != exp_all_f8 {
            mismatches.push(mismatch(
                "HG-7",
                f8.name,
                endpoint,
                exp_all_f8.to_string(),
                actual.to_string(),
                "Unscoped Destination/Geo/Traffic/Insight must include Internet + Internal",
            ));
        }
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-7",
        subcheck: "collector_http_query_window_uniformity",
        fixture: "F1+F8",
        status,
        summary: format!(
            "Destination/Geo/Traffic/Insight half-open [from,to) parity: F1 split {left_exp}+{right_exp}={all_exp}B, overlapping={left_exp}B, empty/reversed=0B; F8 internet={exp_inet}B, all={exp_all_f8}B"
        ),
        mismatches,
    }
}

/// HG-8 (Part A): IPv6 multi-address collapse + Internal/Internet scope isolation +
/// identified + unidentified (`device_id=0`) byte closure (F8).
#[must_use]
pub fn check_hg8_device_ipv6_and_scope_closure<H: OracleHarness>() -> GateCheckReport {
    let scenario = f8_ipv6_multi_addr_and_internal_scope();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let mut mismatches = Vec::new();

    let act_devices = harness.device_count();
    let exp_devices = i64::try_from(oracle.known_devices.len()).unwrap();
    if act_devices != exp_devices {
        mismatches.push(mismatch(
            "HG-8",
            scenario.name,
            "devices.ipv6_multi_addr_collapse",
            exp_devices.to_string(),
            act_devices.to_string(),
            "crates/storage/src/lib.rs:3466-3524 persist_devices",
        ));
    }

    let exp_scopes = oracle.bytes_by_scope();
    let exp_inet = *exp_scopes.get(&ScopeKind::Internet).unwrap_or(&0) as i128;
    let exp_int = *exp_scopes.get(&ScopeKind::Internal).unwrap_or(&0) as i128;
    let act_inet = harness.scope_bytes(ScopeKind::Internet as i64);
    let act_int = harness.scope_bytes(ScopeKind::Internal as i64);
    if act_inet != exp_inet || act_int != exp_int {
        mismatches.push(mismatch(
            "HG-8",
            scenario.name,
            "scope_isolation_internet_vs_internal",
            format!("internet={exp_inet}, internal={exp_int}"),
            format!("internet={act_inet}, internal={act_int}"),
            "crates/storage/src/lib.rs:3813-3839",
        ));
    }

    let (exp_id, exp_unid) = oracle.identified_and_unidentified_bytes("gw-1");
    let act_id = harness.sum_table("traffic_device_minute").total_bytes();
    let act_unid = harness.unidentified_scope_bytes();
    let act_total = harness.sum_table("traffic_total_minute").total_bytes();
    if act_id != exp_id as i128 || act_unid != exp_unid as i128 || act_id + act_unid != act_total {
        mismatches.push(mismatch(
            "HG-8",
            scenario.name,
            "identified_plus_unidentified_closure",
            format!("id={exp_id}, unid={exp_unid}, sum={}", exp_id + exp_unid),
            format!("id={act_id}, unid={act_unid}, total={act_total}"),
            "crates/storage/src/lib.rs:3757-3812",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-8",
        subcheck: "device_ipv6_and_scope_closure",
        fixture: scenario.name,
        status,
        summary:
            "Multi-IPv6 device collapse, Internet/Internal scope isolation, and device_id=0 closure"
                .to_owned(),
        mismatches,
    }
}

/// HG-8 (Part B): Orthogonal `unknown` vs `protocol:<id>` consistency across
/// `traffic_application_minute`, `traffic_scope_minute`, `flow_sessions`, and `unknown_ratio` (F7).
#[must_use]
pub fn check_hg8_unknown_vs_protocol_orthogonality<H: OracleHarness>() -> GateCheckReport {
    let scenario = f7_unknown_vs_protocol_orthogonal();
    let (oracle, harness) = run_scenario::<H>(&scenario);
    let mut mismatches = Vec::new();

    // Group (a): youtube+quic (60kB), (b): unknown+tls (30kB), (c): unknown+unknown (10kB).
    let app_min = harness.bytes_by_application("traffic_application_minute", None);
    let scope_min = harness.bytes_by_application("traffic_scope_minute", None);
    let app_unknown_bytes = *app_min.get("unknown").unwrap_or(&0);
    let scope_unknown_bytes = *scope_min.get("unknown").unwrap_or(&0);

    // Contract: traffic_application_minute, traffic_scope_minute, flow_sessions, and unknown_ratio
    // must use one consistent orthogonal definition of `unknown` vs `protocol:<id>`.
    if app_unknown_bytes != scope_unknown_bytes {
        mismatches.push(mismatch(
            "HG-8",
            scenario.name,
            "unknown_bytes.app_minute_vs_scope_minute",
            format!("equal unknown bytes across tables (oracle pure_unknown=10000, app_unknown=40000)"),
            format!(
                "traffic_application_minute['unknown']={app_unknown_bytes} (rewrote tls to 'protocol:tls'), traffic_scope_minute['unknown']={scope_unknown_bytes}"
            ),
            "crates/storage/src/lib.rs:3744-3756 rewrites unknown+tls -> 'protocol:tls' in traffic_application_minute only, causing Insights vs Diagnostics unknown_ratio split (lib.rs:2221)",
        ));
    }

    // Also verify F6 shared CDN domain & destination isolation while we check dimension orthogonality.
    let f6 = f6_shared_cdn_ip_multi_domain();
    let (oracle_f6, harness_f6) = run_scenario::<H>(&f6);
    let exp_dom = oracle_f6.bytes_by_domain();
    let act_dom = harness_f6.bytes_by_domain("traffic_domain_minute");
    let exp_dst = oracle_f6.bytes_by_destination();
    let act_dst = harness_f6.bytes_by_destination("traffic_destination_minute");
    for (d, b) in &exp_dom {
        if act_dom.get(d).copied().unwrap_or(0) != *b as i128 {
            mismatches.push(mismatch(
                "HG-8",
                f6.name,
                format!("shared_cdn_domain.{d}"),
                b.to_string(),
                act_dom.get(d).copied().unwrap_or(0).to_string(),
                "crates/storage/src/lib.rs:3784-3800",
            ));
        }
    }
    for (ip, b) in &exp_dst {
        if act_dst.get(ip).copied().unwrap_or(0) != *b as i128 {
            mismatches.push(mismatch(
                "HG-8",
                f6.name,
                "shared_cdn_destination_sum",
                b.to_string(),
                act_dst.get(ip).copied().unwrap_or(0).to_string(),
                "crates/storage/src/lib.rs:3801-3811",
            ));
        }
    }

    // Check unknown_ratio against pure unknown (1/3 of flows) vs app-unknown (2/3 of flows).
    let diag_unknown_ratio = harness.unknown_ratio(BASE_ALIGNED_MS);
    let app_table_unknown_ratio =
        app_unknown_bytes as f64 / oracle.total_counters().total_bytes() as f64;
    if (diag_unknown_ratio - app_table_unknown_ratio).abs() > 0.05 && mismatches.is_empty() {
        mismatches.push(mismatch(
            "HG-8",
            scenario.name,
            "unknown_ratio_consistency",
            format!("{app_table_unknown_ratio:.3}"),
            format!("{diag_unknown_ratio:.3}"),
            "crates/storage/src/lib.rs:2219-2231",
        ));
    }

    let status = if mismatches.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    GateCheckReport {
        gate: "HG-8",
        subcheck: "unknown_vs_protocol_orthogonality_and_cdn",
        fixture: "F6+F7",
        status,
        summary: "Orthogonal unknown vs protocol:<id> across rollups/sessions + F6 shared CDN domain/IP isolation".to_owned(),
        mismatches,
    }
}

/// Pure gate judgment shared by individual gate tests and `known_defect_snapshot_is_unchanged`.
///
/// Returns `Ok(())` when the gate passed with zero mismatches, or `Err(diagnostic)` on failure.
pub fn judge_gate_report(report: &GateCheckReport) -> Result<(), String> {
    if !report.mismatches.is_empty() {
        let details = report
            .mismatches
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n\n");
        return Err(format!(
            "\n{} ({}) [{}]\n{}\n",
            report.gate, report.subcheck, report.fixture, details
        ));
    }
    if report.status != GateStatus::Pass {
        return Err(format!(
            "{} ({}) [{}] returned status {:?} instead of Pass",
            report.gate, report.subcheck, report.fixture, report.status
        ));
    }
    Ok(())
}

/// Evaluate all backend gates for the summary table.
#[must_use]
pub fn evaluate_all_gates<H: OracleHarness>(parity: GateCheckReport) -> Vec<GateCheckReport> {
    vec![
        check_hg1_short_flow_conservation::<H>(),
        check_hg1_late_window_and_crash_checkpoint::<H>(),
        check_hg2_zero_byte_and_flow_count::<H>(),
        check_hg3_dedup_ooo_and_boot_restart::<H>(),
        check_hg3_post_retention_replay_dedup::<H>(),
        check_hg4_five_tuple_reuse::<H>(),
        check_hg5_idempotent_reclassify::<H>(),
        check_hg5_long_flow_and_cross_retention_transfer::<H>(),
        check_hg6_sqlite_tier_rollup_conservation::<H>(),
        check_hg6_historical_read_after_minute_retention::<H>(),
        check_hg6_rust_parquet_1m_5m_1h_1d_routing::<H>(),
        check_hg7_storage_half_open_boundaries::<H>(),
        check_hg7_collector_http_query_window_uniformity::<H>(),
        check_hg8_device_ipv6_and_scope_closure::<H>(),
        check_hg8_unknown_vs_protocol_orthogonality::<H>(),
        parity,
    ]
}
