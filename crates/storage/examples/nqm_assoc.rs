//! Throwaway: time the client-association scan with production query limits.
//!
//! Usage: nqm_assoc <traffic-dir> <device-id> <from-ms> <to-ms> [scope]

use std::path::Path;

use netqmon_storage::engine::{DeviceId, TrafficEngine};
use netqmon_storage::query::{QueryEngine, QueryLimits, TimeWindow};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let engine = TrafficEngine::open(Path::new(&args[1]))?;
    let device = DeviceId(args[2].parse()?);
    let from: u64 = args[3].parse()?;
    let to: u64 = args[4].parse()?;
    let scope = match args.get(5).map(String::as_str) {
        Some("internet") => Some(netqmon_protocol::v1::FlowScope::Internet),
        Some("internal") => Some(netqmon_protocol::v1::FlowScope::Internal),
        _ => None,
    };

    let limits = QueryLimits::default();
    println!("limits: {limits:?}");
    let query = QueryEngine::new(limits)?;
    let budget = query.session_scan_budget();
    let started = std::time::Instant::now();
    let mut rows = 0u64;
    let mut apps = std::collections::HashMap::<String, (u64, u64)>::new();
    let result =
        engine.visit_client_associations(&budget, (from, to), device, scope, &mut |record| {
            rows += 1;
            let entry = apps.entry(record.application_id.to_owned()).or_default();
            entry.0 += record.upload_bytes;
            entry.1 += record.download_bytes;
            Ok(())
        });
    let elapsed = started.elapsed();
    match result {
        Ok(stats) => println!("ok stats={stats:?}"),
        Err(error) => println!("scan stopped: {error:?}"),
    }
    println!(
        "rows_visited={rows} elapsed_ms={} apps={}",
        elapsed.as_millis(),
        apps.len()
    );
    let mut list: Vec<_> = apps.into_iter().collect();
    list.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.0));
    for (app, (up, down)) in list.iter().take(6) {
        println!("  {app:40} up={up:>12} down={down:>12}");
    }
    let _ = TimeWindow {
        from_ms: 0,
        to_ms: 0,
    };
    Ok(())
}
