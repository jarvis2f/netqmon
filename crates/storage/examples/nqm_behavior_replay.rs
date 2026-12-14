//! Offline traffic behavior replay CLI.
//!
//! Reads a verified frozen snapshot via `FrozenBehaviorReader`, evaluates
//! fixed-point behavior rules (`evaluate_behavior` and optionally
//! `evaluate_sensitivity_matrix`), and reconciles the full multi-scope ledger
//! (`summarize_ledger`).
//!
//! Usage:
//!   `nqm_behavior_replay capture ROOT [--no-cold-contributions] [--no-cold-sessions]`
//!   `nqm_behavior_replay replay ROOT INVENTORY FROM_MS TO_MS [--sensitivity] [--budget BUDGET_JSON]`
//!
//! Supported aligned UTC replay durations: 5, 10, or 30 minutes.
//! Deterministic `BehaviorJsonlRecord` lines are written to stdout (with no
//! runtime statistics). A structured summary report JSON is written to stderr.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};

use netqmon_storage::behavior::reader::{
    ColdEnablement, FrozenBehaviorReader, FrozenSnapshotInventory, PartReadStats,
    SnapshotInconsistent,
};
use netqmon_storage::behavior::rules::{
    BehaviorEvaluationOutput, BehaviorLedgerSummary, BehaviorRuleConfig, SensitivityEvaluation,
    default_sensitivity_configs, encode_jsonl, evaluate_behavior, evaluate_sensitivity_matrix,
    is_device_any_rule_candidate, is_device_candidate_for_rule, summarize_ledger,
};
use netqmon_storage::behavior::{
    BehaviorBudget, BehaviorCompleteness, BehaviorCoverage, BehaviorGroupKey, BehaviorJsonlRecord,
    BehaviorRuleId, BehaviorScope, BehaviorSnapshotReadStats, BehaviorWindow,
};
use netqmon_storage::engine::{DeviceId, GatewayId};
use serde::Serialize;

const MINUTE_MS: i64 = 60_000;
const ALLOWED_DURATIONS_MS: [i64; 3] = [5 * MINUTE_MS, 10 * MINUTE_MS, 30 * MINUTE_MS];

const ALL_RULES: [BehaviorRuleId; 3] = [
    BehaviorRuleId::MultiPeerUpload,
    BehaviorRuleId::SustainedUpload,
    BehaviorRuleId::SustainedDownload,
];

#[derive(Debug, Default, Serialize)]
struct LedgerScopeTotals {
    cells: usize,
    upload_bytes: u64,
    download_bytes: u64,
    unknown_bytes: u64,
}

#[derive(Debug, Serialize)]
struct LedgerReport {
    cell_count: usize,
    total_upload_bytes: u64,
    total_download_bytes: u64,
    total_unknown_bytes: u64,
    counter_overflow: bool,
    by_scope: BTreeMap<BehaviorScope, LedgerScopeTotals>,
}

#[derive(Debug, Serialize)]
struct CandidateReport {
    total_internet_devices: usize,
    any_rule_candidates: usize,
    by_rule: BTreeMap<BehaviorRuleId, usize>,
}

#[derive(Debug, Default, Serialize)]
struct RuleOutcomeCounts {
    evaluated: usize,
    hits: usize,
    misses: usize,
}

#[derive(Debug, Serialize)]
struct EvaluationReport {
    rule_version: String,
    records_emitted: usize,
    rows_examined: u64,
    groups_tracked: usize,
    peer_entries_tracked: usize,
    estimated_memory_bytes: u64,
    rule_counts: BTreeMap<BehaviorRuleId, RuleOutcomeCounts>,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
struct SensitivityRuleDelta {
    gained_hits: usize,
    lost_hits: usize,
    hit_delta: i64,
    unavailable_comparisons: usize,
}

#[derive(Debug, Serialize)]
struct SensitivityVariantReport {
    rule_version: String,
    completeness: BehaviorCompleteness,
    comparison_available: bool,
    records_emitted: usize,
    rule_counts: BTreeMap<BehaviorRuleId, RuleOutcomeCounts>,
    deltas_vs_baseline: BTreeMap<BehaviorRuleId, SensitivityRuleDelta>,
}

#[derive(Debug, Serialize)]
struct ReadStatsReport {
    snapshot: BehaviorSnapshotReadStats,
    parts_examined: u64,
    parts_skipped: u64,
    read_amplification: Option<f64>,
    parts: Vec<PartReadStats>,
}

#[derive(Debug, Serialize)]
struct ReplaySummaryReport {
    window: BehaviorWindow,
    duration_minutes: i64,
    coverage: BehaviorCoverage,
    ledger: LedgerReport,
    candidates: CandidateReport,
    evaluation: EvaluationReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensitivity: Option<Vec<SensitivityVariantReport>>,
    read_stats: ReadStatsReport,
}

fn checked_add_flag(lhs: u64, rhs: u64, overflow: &mut bool) -> u64 {
    if let Some(sum) = lhs.checked_add(rhs) {
        sum
    } else {
        *overflow = true;
        lhs.saturating_add(rhs)
    }
}

fn build_ledger_report(ledger: &BehaviorLedgerSummary) -> LedgerReport {
    let mut by_scope: BTreeMap<BehaviorScope, LedgerScopeTotals> = BTreeMap::new();
    let mut total_upload_bytes = 0_u64;
    let mut total_download_bytes = 0_u64;
    let mut total_unknown_bytes = 0_u64;
    let mut counter_overflow = ledger.counter_overflow;

    for (key, totals) in &ledger.totals {
        total_upload_bytes = checked_add_flag(
            total_upload_bytes,
            totals.upload_bytes,
            &mut counter_overflow,
        );
        total_download_bytes = checked_add_flag(
            total_download_bytes,
            totals.download_bytes,
            &mut counter_overflow,
        );
        total_unknown_bytes = checked_add_flag(
            total_unknown_bytes,
            totals.unknown_bytes,
            &mut counter_overflow,
        );

        let scope_entry = by_scope.entry(key.scope).or_default();
        scope_entry.cells += 1;
        scope_entry.upload_bytes = checked_add_flag(
            scope_entry.upload_bytes,
            totals.upload_bytes,
            &mut counter_overflow,
        );
        scope_entry.download_bytes = checked_add_flag(
            scope_entry.download_bytes,
            totals.download_bytes,
            &mut counter_overflow,
        );
        scope_entry.unknown_bytes = checked_add_flag(
            scope_entry.unknown_bytes,
            totals.unknown_bytes,
            &mut counter_overflow,
        );
    }

    LedgerReport {
        cell_count: ledger.totals.len(),
        total_upload_bytes,
        total_download_bytes,
        total_unknown_bytes,
        counter_overflow,
        by_scope,
    }
}

fn build_candidate_report(
    ledger: &BehaviorLedgerSummary,
    config: &BehaviorRuleConfig,
) -> CandidateReport {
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

    let mut any_rule_candidates = 0_usize;
    let mut by_rule: BTreeMap<BehaviorRuleId, usize> =
        ALL_RULES.into_iter().map(|rule| (rule, 0)).collect();

    for &(upload, download) in per_device.values() {
        if is_device_any_rule_candidate(upload, download, config) {
            any_rule_candidates += 1;
        }
        for rule in ALL_RULES {
            if is_device_candidate_for_rule(rule, upload, download, config)
                && let Some(count) = by_rule.get_mut(&rule)
            {
                *count += 1;
            }
        }
    }

    CandidateReport {
        total_internet_devices: per_device.len(),
        any_rule_candidates,
        by_rule,
    }
}

fn summarize_rule_counts(
    records: &[BehaviorJsonlRecord],
) -> BTreeMap<BehaviorRuleId, RuleOutcomeCounts> {
    let mut counts: BTreeMap<BehaviorRuleId, RuleOutcomeCounts> = ALL_RULES
        .into_iter()
        .map(|rule| (rule, RuleOutcomeCounts::default()))
        .collect();

    for record in records {
        for (&rule, verdict) in &record.rules {
            let entry = counts.entry(rule).or_default();
            entry.evaluated += 1;
            if verdict.hit {
                entry.hits += 1;
            } else {
                entry.misses += 1;
            }
        }
    }

    counts
}

fn hit_map(records: &[BehaviorJsonlRecord]) -> BTreeMap<(BehaviorGroupKey, BehaviorRuleId), bool> {
    let mut hits = BTreeMap::new();
    for record in records {
        for (&rule, verdict) in &record.rules {
            hits.insert((record.group, rule), verdict.hit);
        }
    }
    hits
}

fn build_sensitivity_report(
    baseline: &BehaviorEvaluationOutput,
    matrix: &[SensitivityEvaluation],
) -> Vec<SensitivityVariantReport> {
    let base_complete = baseline.coverage.completeness == BehaviorCompleteness::Complete;
    let base_hits = hit_map(&baseline.records);
    matrix
        .iter()
        .map(|variant| {
            let variant_complete =
                variant.output.coverage.completeness == BehaviorCompleteness::Complete;
            let comparison_available = base_complete && variant_complete;
            let variant_hits = hit_map(&variant.output.records);
            let mut deltas: BTreeMap<BehaviorRuleId, SensitivityRuleDelta> = ALL_RULES
                .into_iter()
                .map(|rule| (rule, SensitivityRuleDelta::default()))
                .collect();

            if comparison_available {
                for (&(group, rule), &var_hit) in &variant_hits {
                    if let Some(delta) = deltas.get_mut(&rule) {
                        if let Some(&base_hit) = base_hits.get(&(group, rule)) {
                            if var_hit && !base_hit {
                                delta.gained_hits += 1;
                                delta.hit_delta += 1;
                            } else if !var_hit && base_hit {
                                delta.lost_hits += 1;
                                delta.hit_delta -= 1;
                            }
                        } else {
                            delta.unavailable_comparisons += 1;
                        }
                    }
                }
                for &(group, rule) in base_hits.keys() {
                    if !variant_hits.contains_key(&(group, rule))
                        && let Some(delta) = deltas.get_mut(&rule)
                    {
                        delta.unavailable_comparisons += 1;
                    }
                }
            } else {
                for &(_, rule) in base_hits.keys() {
                    if let Some(delta) = deltas.get_mut(&rule) {
                        delta.unavailable_comparisons += 1;
                    }
                }
                for &(group, rule) in variant_hits.keys() {
                    if !base_hits.contains_key(&(group, rule))
                        && let Some(delta) = deltas.get_mut(&rule)
                    {
                        delta.unavailable_comparisons += 1;
                    }
                }
            }

            SensitivityVariantReport {
                rule_version: variant.rule_version.clone(),
                completeness: variant.output.coverage.completeness,
                comparison_available,
                records_emitted: variant.output.records.len(),
                rule_counts: summarize_rule_counts(&variant.output.records),
                deltas_vs_baseline: deltas,
            }
        })
        .collect()
}

fn build_evaluation_report(
    rule_version: &str,
    output: &BehaviorEvaluationOutput,
) -> EvaluationReport {
    EvaluationReport {
        rule_version: rule_version.to_owned(),
        records_emitted: output.records.len(),
        rows_examined: output.rows_examined,
        groups_tracked: output.groups_tracked,
        peer_entries_tracked: output.peer_entries_tracked,
        estimated_memory_bytes: output.estimated_memory_bytes,
        rule_counts: summarize_rule_counts(&output.records),
    }
}

fn parse_replay_flags(
    flags: &[String],
) -> Result<(bool, BehaviorBudget), Box<dyn std::error::Error>> {
    let mut sensitivity = false;
    let mut budget = BehaviorBudget::default();
    let mut idx = 0_usize;

    while idx < flags.len() {
        match flags[idx].as_str() {
            "--sensitivity" => {
                sensitivity = true;
                idx += 1;
            }
            "--budget" => {
                let raw = flags
                    .get(idx + 1)
                    .ok_or("--budget requires a JSON argument")?;
                budget = serde_json::from_str(raw)?;
                idx += 2;
            }
            other => return Err(format!("unknown replay option: {other}").into()),
        }
    }

    Ok((sensitivity, budget))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let report_err = |err: &SnapshotInconsistent| {
        if let Ok(json) = serde_json::to_string(err) {
            eprintln!("{json}");
        }
    };

    match args.as_slice() {
        [command, root, flags @ ..] if command == "capture" => {
            let mut cold = ColdEnablement::default();
            for flag in flags {
                match flag.as_str() {
                    "--no-cold-contributions" => cold.contributions = false,
                    "--no-cold-sessions" => cold.sessions = false,
                    other => return Err(format!("unknown capture option: {other}").into()),
                }
            }
            let inventory = FrozenSnapshotInventory::capture(root, cold).inspect_err(report_err)?;
            serde_json::to_writer(&mut out, &inventory)?;
            writeln!(out)?;
        }
        [command, root, inventory_path, from, to, flags @ ..] if command == "replay" => {
            let window = BehaviorWindow::new(from.parse()?, to.parse()?)
                .map_err(|reason| format!("invalid window: {reason:?}"))?;
            if !ALLOWED_DURATIONS_MS.contains(&window.duration_ms()) {
                return Err(format!(
                    "unsupported replay window duration {} ms; expected 5, 10, or 30 aligned UTC minutes",
                    window.duration_ms()
                )
                .into());
            }
            let (run_sensitivity, budget) = parse_replay_flags(flags)?;
            let inventory: FrozenSnapshotInventory =
                serde_json::from_reader(File::open(inventory_path)?)?;
            let reader = FrozenBehaviorReader::open(root, &inventory).inspect_err(report_err)?;
            let read = reader.read_window(window, budget).inspect_err(report_err)?;

            let ledger = summarize_ledger(window, &read.records);
            let default_config = BehaviorRuleConfig::default();
            let candidate_report = build_candidate_report(&ledger, &default_config);

            let (baseline_output, sensitivity_report) = if run_sensitivity {
                let configs = default_sensitivity_configs();
                let matrix = evaluate_sensitivity_matrix(
                    window,
                    &read.coverage,
                    budget,
                    &configs,
                    &read.records,
                );
                let baseline = matrix
                    .first()
                    .map(|first| first.output.clone())
                    .ok_or("sensitivity matrix produced no baseline")?;
                let report = build_sensitivity_report(&baseline, &matrix);
                (baseline, Some(report))
            } else {
                let baseline = evaluate_behavior(
                    window,
                    read.coverage.clone(),
                    budget,
                    default_config.clone(),
                    &read.records,
                );
                (baseline, None)
            };

            let jsonl = encode_jsonl(&baseline_output.records)?;
            out.write_all(jsonl.as_bytes())?;
            out.flush()?;

            let summary = ReplaySummaryReport {
                window,
                duration_minutes: window.minute_count(),
                coverage: baseline_output.coverage.clone(),
                ledger: build_ledger_report(&ledger),
                candidates: candidate_report,
                evaluation: build_evaluation_report(&default_config.rule_version, &baseline_output),
                sensitivity: sensitivity_report,
                read_stats: ReadStatsReport {
                    snapshot: read.stats,
                    parts_examined: read.parts_examined,
                    parts_skipped: read.parts_skipped,
                    read_amplification: read.read_amplification,
                    parts: read.parts,
                },
            };
            eprintln!("{}", serde_json::to_string(&summary)?);
        }
        _ => {
            return Err(
                "expected `capture ROOT [--no-cold-contributions] [--no-cold-sessions]` or \
                 `replay ROOT INVENTORY FROM_MS TO_MS [--sensitivity] [--budget BUDGET_JSON]`"
                    .into(),
            );
        }
    }

    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use netqmon_storage::behavior::rules::{
        BehaviorLedgerKey, BehaviorLedgerTotals, complete_coverage,
    };
    use netqmon_storage::behavior::{
        BehaviorFeatureSummary, BehaviorReasonCode, BehaviorRuleHit, DeviceGroupKey,
    };

    use super::*;

    #[test]
    fn ledger_report_propagates_cross_device_aggregate_overflow() {
        let mut ledger = BehaviorLedgerSummary::default();
        ledger.totals.insert(
            BehaviorLedgerKey {
                gateway_id: GatewayId(1),
                device_id: DeviceId(1),
                scope: BehaviorScope::Internet,
                window_minute_ms: 0,
            },
            BehaviorLedgerTotals {
                upload_bytes: u64::MAX,
                download_bytes: 0,
                unknown_bytes: 0,
            },
        );
        ledger.totals.insert(
            BehaviorLedgerKey {
                gateway_id: GatewayId(1),
                device_id: DeviceId(2),
                scope: BehaviorScope::Internet,
                window_minute_ms: 0,
            },
            BehaviorLedgerTotals {
                upload_bytes: 1,
                download_bytes: 0,
                unknown_bytes: 0,
            },
        );
        assert!(!ledger.counter_overflow);

        let report = build_ledger_report(&ledger);
        assert!(report.counter_overflow);
        assert_eq!(report.total_upload_bytes, u64::MAX);
        assert_eq!(
            report.by_scope[&BehaviorScope::Internet].upload_bytes,
            u64::MAX
        );
    }

    #[test]
    fn sensitivity_report_marks_budget_truncated_variant_unavailable_instead_of_lost_hits() {
        let window = BehaviorWindow::new(0, 600_000).unwrap();
        let complete = complete_coverage(window);
        let group = BehaviorGroupKey::Device(DeviceGroupKey {
            gateway_id: GatewayId(1),
            device_id: DeviceId(10),
            scope: BehaviorScope::Internet,
        });
        let baseline = BehaviorEvaluationOutput {
            window,
            coverage: complete.clone(),
            records: vec![BehaviorJsonlRecord {
                window,
                group,
                coverage: complete,
                features: BehaviorFeatureSummary::default(),
                rules: BTreeMap::from([(
                    BehaviorRuleId::SustainedUpload,
                    BehaviorRuleHit {
                        rule_version: "tb-v1".to_owned(),
                        hit: true,
                    },
                )]),
            }],
            rows_examined: 1,
            groups_tracked: 1,
            peer_entries_tracked: 1,
            estimated_memory_bytes: 512,
        };

        let mut partial_cov = complete_coverage(window);
        partial_cov.completeness = BehaviorCompleteness::Partial;
        partial_cov.scan_partial = true;
        partial_cov.reason_codes = BTreeSet::from([BehaviorReasonCode::BudgetMemoryExceeded]);
        let truncated_variant = SensitivityEvaluation {
            rule_version: "tb-v1-truncated".to_owned(),
            config: BehaviorRuleConfig::default(),
            output: BehaviorEvaluationOutput {
                window,
                coverage: partial_cov,
                records: Vec::new(),
                rows_examined: 1,
                groups_tracked: 1,
                peer_entries_tracked: 1,
                estimated_memory_bytes: 512,
            },
        };

        let report = build_sensitivity_report(&baseline, &[truncated_variant]);
        assert_eq!(report.len(), 1);
        assert!(!report[0].comparison_available);
        assert_eq!(report[0].completeness, BehaviorCompleteness::Partial);
        let sustained = &report[0].deltas_vs_baseline[&BehaviorRuleId::SustainedUpload];
        assert_eq!(sustained.gained_hits, 0);
        assert_eq!(sustained.lost_hits, 0);
        assert_eq!(sustained.hit_delta, 0);
        assert_eq!(sustained.unavailable_comparisons, 1);
    }
}
