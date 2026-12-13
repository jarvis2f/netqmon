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

#[derive(Debug, Default, Serialize)]
struct SensitivityRuleDelta {
    gained_hits: usize,
    lost_hits: usize,
    hit_delta: i64,
}

#[derive(Debug, Serialize)]
struct SensitivityVariantReport {
    rule_version: String,
    completeness: BehaviorCompleteness,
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

fn build_ledger_report(ledger: &BehaviorLedgerSummary) -> LedgerReport {
    let mut by_scope: BTreeMap<BehaviorScope, LedgerScopeTotals> = BTreeMap::new();
    let mut total_upload_bytes = 0_u64;
    let mut total_download_bytes = 0_u64;
    let mut total_unknown_bytes = 0_u64;

    for (key, totals) in &ledger.totals {
        total_upload_bytes = total_upload_bytes.saturating_add(totals.upload_bytes);
        total_download_bytes = total_download_bytes.saturating_add(totals.download_bytes);
        total_unknown_bytes = total_unknown_bytes.saturating_add(totals.unknown_bytes);

        let scope_entry = by_scope.entry(key.scope).or_default();
        scope_entry.cells += 1;
        scope_entry.upload_bytes = scope_entry.upload_bytes.saturating_add(totals.upload_bytes);
        scope_entry.download_bytes = scope_entry
            .download_bytes
            .saturating_add(totals.download_bytes);
        scope_entry.unknown_bytes = scope_entry
            .unknown_bytes
            .saturating_add(totals.unknown_bytes);
    }

    LedgerReport {
        cell_count: ledger.totals.len(),
        total_upload_bytes,
        total_download_bytes,
        total_unknown_bytes,
        counter_overflow: ledger.counter_overflow,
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
    baseline_records: &[BehaviorJsonlRecord],
    matrix: &[SensitivityEvaluation],
) -> Vec<SensitivityVariantReport> {
    let base_hits = hit_map(baseline_records);
    matrix
        .iter()
        .map(|variant| {
            let variant_hits = hit_map(&variant.output.records);
            let mut deltas: BTreeMap<BehaviorRuleId, SensitivityRuleDelta> = ALL_RULES
                .into_iter()
                .map(|rule| (rule, SensitivityRuleDelta::default()))
                .collect();

            for (&(group, rule), &var_hit) in &variant_hits {
                let base_hit = base_hits.get(&(group, rule)).copied().unwrap_or(false);
                if let Some(delta) = deltas.get_mut(&rule) {
                    if var_hit && !base_hit {
                        delta.gained_hits += 1;
                        delta.hit_delta += 1;
                    } else if !var_hit && base_hit {
                        delta.lost_hits += 1;
                        delta.hit_delta -= 1;
                    }
                }
            }
            for (&(group, rule), &base_hit) in &base_hits {
                if base_hit
                    && !variant_hits.contains_key(&(group, rule))
                    && let Some(delta) = deltas.get_mut(&rule)
                {
                    delta.lost_hits += 1;
                    delta.hit_delta -= 1;
                }
            }

            SensitivityVariantReport {
                rule_version: variant.rule_version.clone(),
                completeness: variant.output.coverage.completeness,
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
                let report = build_sensitivity_report(&baseline.records, &matrix);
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
