//! Offline only. Redirect capture stdout to an external inventory file.
//! `nqm_behavior_read capture ROOT [--no-cold-contributions] [--no-cold-sessions]`
//! `nqm_behavior_read read ROOT INVENTORY FROM_MS TO_MS [BUDGET_JSON]`
//! The read command writes additive slices as JSONL to stdout and a separate
//! coverage and measurement summary to stderr. Keep both outputs private.
use std::fs::File;
use std::io::{self, Write};

use netqmon_storage::behavior::reader::{
    ColdEnablement, FrozenBehaviorReader, FrozenSnapshotInventory, SnapshotInconsistent,
};
use netqmon_storage::behavior::{BehaviorBudget, BehaviorWindow};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let report = |err: &SnapshotInconsistent| {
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
                    _ => return Err("unknown capture option".into()),
                }
            }
            let inventory = FrozenSnapshotInventory::capture(root, cold).inspect_err(report)?;
            serde_json::to_writer(&mut out, &inventory)?;
            writeln!(out)?;
        }
        [command, root, path, from, to, extra @ ..] if command == "read" && extra.len() <= 1 => {
            let window = BehaviorWindow::new(from.parse()?, to.parse()?)
                .map_err(|reason| format!("invalid window {reason:?}"))?;
            let budget: BehaviorBudget = extra
                .first()
                .map(|s| serde_json::from_str(s))
                .transpose()?
                .unwrap_or_default();
            let inventory = serde_json::from_reader(File::open(path)?)?;
            let reader = FrozenBehaviorReader::open(root, &inventory).inspect_err(report)?;
            let result = reader.read_window(window, budget).inspect_err(report)?;
            for record in &result.records {
                serde_json::to_writer(&mut out, record)?;
                writeln!(out)?;
            }
            out.flush()?;
            eprintln!("{}", serde_json::to_string(&result)?);
        }
        _ => {
            return Err(
                "expected capture ROOT [FLAGS] or read ROOT INVENTORY FROM_MS TO_MS [BUDGET_JSON]"
                    .into(),
            );
        }
    }
    out.flush()?;
    Ok(())
}
