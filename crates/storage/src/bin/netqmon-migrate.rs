//! `netqmon-migrate`: import legacy control-plane metadata into a fresh SQLite database.
//!
//! Usage:
//! ```text
//! netqmon-migrate --from <legacy.db> --to <control.db> [--dry-run] [--merge] [--skip-orphans]
//!                 [--without-evidence] [--json] [--help]
//! ```

use std::io::{self, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use netqmon_storage::control_plane_import::{
    ImportError, ImportOptions, ImportReport, import_control_plane,
};

const USAGE: &str = "\
netqmon-migrate - import legacy control-plane metadata into a new SQLite database

Usage:
  netqmon-migrate --from <legacy.db> --to <control.db> [OPTIONS]

Options:
  --from <legacy.db>  Legacy SQLite database to read (opened read-only).
  --to <control.db>   Target control-plane SQLite database; must be a new path unless --merge.
  --dry-run            Copy and report statistics, then roll back; writes nothing.
  --merge              Append into a target that already contains rows.
  --skip-orphans       Skip rows whose foreign-key parent is missing in the source.
  --without-evidence   Do not copy the device_evidence table.
  --json               Print the report as JSON instead of a table.
  --help, -h           Show this help.

The source must be checkpointed: stop all writers and run
  sqlite3 <legacy.db> \"PRAGMA wal_checkpoint(TRUNCATE);\"
before importing. Run this import before starting the upgraded Collector.
";

const NOT_MIGRATED: &str = "Not migrated: traffic_* / flow_* / flow_rollup_* tables, dns_observations, ingest_batches, auth_sessions.";

struct Cli {
    from: PathBuf,
    to: PathBuf,
    options: ImportOptions,
    dry_run: bool,
    json: bool,
}

enum Parsed {
    Help,
    Run(Cli),
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&arguments) {
        Ok(Parsed::Help) => {
            let mut stdout = io::stdout();
            let _ = stdout.write_all(USAGE.as_bytes());
            let _ = stdout.flush();
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(cli)) => cli,
        Err(message) => {
            eprintln!("{message}");
            eprintln!();
            let mut stderr = io::stderr();
            let _ = stderr.write_all(USAGE.as_bytes());
            return ExitCode::from(2);
        }
    };

    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

fn parse_args(arguments: &[String]) -> Result<Parsed, String> {
    let mut from = None;
    let mut to = None;
    let mut dry_run = false;
    let mut merge = false;
    let mut skip_orphans = false;
    let mut without_evidence = false;
    let mut json = false;

    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--help" | "-h" => return Ok(Parsed::Help),
            "--dry-run" => dry_run = true,
            "--merge" => merge = true,
            "--skip-orphans" => skip_orphans = true,
            "--without-evidence" => without_evidence = true,
            "--json" => json = true,
            "--from" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| "--from requires a path".to_owned())?;
                from = Some(PathBuf::from(value));
            }
            "--to" => {
                index += 1;
                let value = arguments
                    .get(index)
                    .ok_or_else(|| "--to requires a path".to_owned())?;
                to = Some(PathBuf::from(value));
            }
            unknown => return Err(format!("unknown argument '{unknown}'")),
        }
        index += 1;
    }

    let from = from.ok_or_else(|| "missing required --from <legacy.db>".to_owned())?;
    let to = to.ok_or_else(|| "missing required --to <control.db>".to_owned())?;

    Ok(Parsed::Run(Cli {
        from,
        to,
        options: ImportOptions {
            include_device_evidence: !without_evidence,
            skip_orphans,
            merge,
        },
        dry_run,
        json,
    }))
}

fn run(cli: &Cli) -> Result<(), ImportError> {
    let report = import_control_plane(&cli.from, &cli.to, &cli.options, cli.dry_run)?;
    if cli.json {
        let encoded = serde_json::to_string_pretty(&report)
            .map_err(|error| ImportError::Io(io::Error::other(error)))?;
        println!("{encoded}");
    } else {
        print_human(&report);
    }
    Ok(())
}

fn print_human(report: &ImportReport) {
    let suffix = if report.dry_run { " (dry run)" } else { "" };
    println!(
        "Imported control-plane data from {} to {}{suffix}",
        report.source.display(),
        report.target.display()
    );
    println!("{NOT_MIGRATED}");
    println!();
    println!(
        "{:<18} {:>8} {:>9} {:>9} {:>8}",
        "table", "source", "inserted", "skipped", "orphans"
    );

    let mut total_source = 0_u64;
    let mut total_inserted = 0_u64;
    let mut total_skipped = 0_u64;
    let mut total_orphans = 0_u64;
    for entry in &report.tables {
        println!(
            "{:<18} {:>8} {:>9} {:>9} {:>8}",
            entry.table,
            entry.source_rows,
            entry.inserted,
            entry.skipped_existing,
            entry.skipped_orphan
        );
        total_source += entry.source_rows;
        total_inserted += entry.inserted;
        total_skipped += entry.skipped_existing;
        total_orphans += entry.skipped_orphan;
    }
    println!(
        "{:<18} {:>8} {:>9} {:>9} {:>8}",
        "total", total_source, total_inserted, total_skipped, total_orphans
    );

    if report.dry_run {
        println!();
        println!("Dry run: no rows were written to the target.");
    }
}
