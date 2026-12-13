//! Throwaway: ASN/ISP distribution of a destination IP list.
//!
//! Usage: asn_dump <mmdb-dir> <ips.csv>

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use netqmon_geo::{GeoProvider, LocalDbProvider};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let load = LocalDbProvider::load(Path::new(&args[1]));
    for warning in &load.warnings {
        eprintln!("warn: {warning}");
    }
    let provider = load.provider;
    println!("provider enabled = {}", provider.is_enabled());

    let text = std::fs::read_to_string(&args[2])?;
    let mut by_asn: BTreeMap<(Option<u32>, String), (u64, u64, u64, u64)> = BTreeMap::new();
    let mut unknown_up = 0u64;
    let mut total_up = 0u64;
    let mut ip_count = 0u64;
    let mut unknown_count = 0u64;
    let mut asns = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut it = line.split(',');
        let Some(ip) = it.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        let up: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let down: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let pkts: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let flows: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        total_up += up;
        ip_count += 1;
        let record = provider.lookup(ip)?.unwrap_or_default();
        match record.asn {
            Some(asn) => {
                asns.insert(asn);
                let org = record.organization.unwrap_or_default();
                let entry = by_asn.entry((Some(asn), org)).or_default();
                entry.0 += up;
                entry.1 += down;
                entry.2 += 1;
                entry.3 += flows;
            }
            None => {
                unknown_up += up;
                unknown_count += 1;
                let entry = by_asn
                    .entry((None, format!("{}", record.country_code.unwrap_or_default())))
                    .or_default();
                entry.0 += up;
                entry.1 += down;
                entry.2 += 1;
                entry.3 += flows;
            }
        }
    }
    let _ = pkts_unused();
    let mut rows: Vec<_> = by_asn.into_iter().collect();
    rows.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.0));
    println!(
        "\nips={ip_count} distinct_asn={} total_up={total_up} unknown_asn_up={unknown_up} ({:.2}%) unknown_ip_count={unknown_count}",
        asns.len(),
        100.0 * unknown_up as f64 / total_up.max(1) as f64
    );
    println!("\n== ASN by upload bytes (top 25)");
    for ((asn, org), (up, down, count, flows)) in rows.iter().take(25) {
        println!(
            "AS{:<8} {:38} up={:>11} share={:>5.1}% ips={:>5} flows={:>6} down={:>10}",
            asn.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            org.chars().take(38).collect::<String>(),
            up,
            100.0 * *up as f64 / total_up.max(1) as f64,
            count,
            flows,
            down
        );
    }
    let top10: u64 = rows.iter().take(10).map(|(_, v)| v.0).sum();
    let top20: u64 = rows.iter().take(20).map(|(_, v)| v.0).sum();
    println!(
        "\ntop10_share={:.1}% top20_share={:.1}% groups={}",
        100.0 * top10 as f64 / total_up.max(1) as f64,
        100.0 * top20 as f64 / total_up.max(1) as f64,
        rows.len()
    );
    Ok(())
}

fn pkts_unused() -> u64 {
    0
}
