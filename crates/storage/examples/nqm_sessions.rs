//! Throwaway forensic dump: session-level analysis for one client over a window.
//!
//! Usage: nqm_sessions <sessions-archive-dir> <from-ms> <to-ms> <client-ip> [out-ip-list]

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};

use arrow_array::cast::AsArray;
use arrow_array::types::{Int64Type, UInt8Type, UInt16Type, UInt64Type};
use arrow_array::{Array, BinaryArray, Int64Array, UInt8Array, UInt16Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

#[derive(Default)]
struct IpAgg {
    up: u64,
    down: u64,
    pkts: u64,
    flows: u64,
    first: i64,
    last: i64,
}

fn ip_from(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes.len() {
        4 => Some(std::net::IpAddr::from([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ])),
        16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(bytes);
            Some(std::net::IpAddr::from(arr))
        }
        _ => None,
    }
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let from: i64 = args[2].parse()?;
    let to: i64 = args[3].parse()?;
    let client: std::net::IpAddr = args[4].parse()?;
    let client_bytes: Vec<u8> = match client {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };

    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("spart-") && n.ends_with(".parquet"))
        })
        .collect();
    files.sort();

    let mut ips: HashMap<std::net::IpAddr, IpAgg> = HashMap::new();
    let mut remote_ports: BTreeMap<u16, (u64, u64, u64)> = BTreeMap::new(); // flows, up, down
    let mut client_ports: BTreeMap<u16, u64> = BTreeMap::new();
    let mut proto_port: BTreeMap<(u8, u16), (u64, u64)> = BTreeMap::new(); // flows, up
    let mut durations: Vec<u64> = Vec::new();
    let mut ended_durations: Vec<u64> = Vec::new();
    let mut per_minute: BTreeMap<i64, (u64, std::collections::HashSet<std::net::IpAddr>, u64)> =
        BTreeMap::new();
    let mut sessions_total = 0u64;
    let mut sessions_ended = 0u64;
    let mut up_only = 0u64;
    let mut ratio_lt_10pct = 0u64;
    let mut bytes_per_pkt: Vec<u64> = Vec::new();
    let mut session_sizes_up: Vec<u64> = Vec::new();
    let mut ip_ports: HashMap<std::net::IpAddr, BTreeMap<u16, (u64, u64)>> = HashMap::new();
    let mut port_up: BTreeMap<u16, (u64, u64, std::collections::HashSet<std::net::IpAddr>)> =
        BTreeMap::new();
    let mut hours: BTreeMap<i64, (u64, u64, std::collections::HashSet<std::net::IpAddr>)> =
        BTreeMap::new();
    let mut big_up_sizes: Vec<u64> = Vec::new();
    let mut client_port_peers: HashMap<u16, (std::collections::HashSet<std::net::IpAddr>, u64)> =
        HashMap::new();
    let mut examples: HashMap<std::net::IpAddr, Vec<(String, String, f64, f64)>> = HashMap::new();
    let mut by_dir: BTreeMap<(u8, u8), (u64, u64, u64)> = BTreeMap::new();
    let mut rows_scanned = 0u64;

    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        // spart-<tier>-<window_start_ms>-<seq>.parquet
        let mut parts = name.trim_end_matches(".parquet").split('-');
        let _ = parts.next();
        let _ = parts.next();
        let window_start: i64 = parts.next().unwrap().parse().unwrap_or(0);
        if window_start + 7_200_000 < from || window_start > to {
            continue;
        }
        let file = File::open(path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)?;
        let reader = builder.build()?;
        for batch in reader {
            let batch = batch?;
            rows_scanned += batch.num_rows() as u64;
            let cip = batch
                .column_by_name("client_ip")
                .unwrap()
                .as_any()
                .downcast_ref::<BinaryArray>()
                .unwrap();
            let rip = batch
                .column_by_name("remote_ip")
                .unwrap()
                .as_any()
                .downcast_ref::<BinaryArray>()
                .unwrap();
            let rport = batch
                .column_by_name("remote_port")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();
            let cport = batch
                .column_by_name("client_port")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();
            let proto = batch
                .column_by_name("protocol")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let started = batch
                .column_by_name("started_at_ms")
                .unwrap()
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let last_seen = batch
                .column_by_name("last_seen_at_ms")
                .unwrap()
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let ended = batch
                .column_by_name("ended_at_ms")
                .unwrap()
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let up = batch
                .column_by_name("upload_bytes")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let down = batch
                .column_by_name("download_bytes")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let dir = batch
                .column_by_name("direction")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let pkts = batch
                .column_by_name("packets")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();

            for i in 0..batch.num_rows() {
                if cip.value(i) != client_bytes.as_slice() {
                    continue;
                }
                let s = started.value(i);
                let l = last_seen.value(i);
                if s >= to || l < from {
                    continue;
                }
                let Some(remote) = ip_from(rip.value(i)) else {
                    continue;
                };
                let u = up.value(i);
                let d = down.value(i);
                let p = pkts.value(i);
                let entry = ips.entry(remote).or_default();
                entry.up += u;
                entry.down += d;
                entry.pkts += p;
                entry.flows += 1;
                entry.first = if entry.first == 0 {
                    s
                } else {
                    entry.first.min(s)
                };
                entry.last = entry.last.max(l);
                let rp = rport.value(i);
                let ipe = ip_ports
                    .entry(remote)
                    .or_default()
                    .entry(rp)
                    .or_insert((0, 0));
                ipe.0 += u;
                ipe.1 += 1;
                let pe = port_up
                    .entry(rp)
                    .or_insert((0, 0, std::collections::HashSet::new()));
                pe.0 += u;
                pe.1 += 1;
                pe.2.insert(remote);
                let he =
                    hours
                        .entry(s / 3_600_000)
                        .or_insert((0, 0, std::collections::HashSet::new()));
                he.0 += u;
                he.1 += 1;
                he.2.insert(remote);
                if d == 0 && u > 1_000_000 && p > 0 {
                    big_up_sizes.push(u / p);
                }
                let rpe = remote_ports.entry(rp).or_insert((0, 0, 0));
                rpe.0 += 1;
                rpe.1 += u;
                rpe.2 += d;
                *client_ports.entry(cport.value(i)).or_default() += 1;
                {
                    let cp = client_port_peers.entry(cport.value(i)).or_default();
                    cp.0.insert(remote);
                    cp.1 += u;
                }
                if examples.entry(remote).or_default().len() < 2 {
                    let reason = batch
                        .column_by_name("reason")
                        .map(|c| {
                            c.as_any()
                                .downcast_ref::<arrow_array::StringArray>()
                                .unwrap()
                                .value(i)
                                .to_owned()
                        })
                        .unwrap_or_default();
                    let ev = batch
                        .column_by_name("evidence_json")
                        .map(|c| {
                            c.as_any()
                                .downcast_ref::<arrow_array::StringArray>()
                                .unwrap()
                                .value(i)
                                .to_owned()
                        })
                        .unwrap_or_default();
                    let pc = batch
                        .column_by_name("proto_conf")
                        .map(|c| {
                            c.as_any()
                                .downcast_ref::<arrow_array::Float64Array>()
                                .unwrap()
                                .value(i)
                        })
                        .unwrap_or(0.0);
                    let oc = batch
                        .column_by_name("org_conf")
                        .map(|c| {
                            c.as_any()
                                .downcast_ref::<arrow_array::Float64Array>()
                                .unwrap()
                                .value(i)
                        })
                        .unwrap_or(0.0);
                    examples
                        .get_mut(&remote)
                        .unwrap()
                        .push((reason, ev, pc, oc));
                }
                let ppe = proto_port.entry((proto.value(i), rp)).or_insert((0, 0));
                ppe.0 += 1;
                ppe.1 += u;
                {
                    let e = by_dir.entry((dir.value(i), proto.value(i))).or_default();
                    e.0 += u;
                    e.1 += d;
                    e.2 += 1;
                }
                sessions_total += 1;
                let dur = (l - s).max(0) as u64;
                durations.push(dur);
                if ended.is_valid(i) {
                    sessions_ended += 1;
                    ended_durations.push((ended.value(i) - s).max(0) as u64);
                }
                if u > 0 && d == 0 {
                    up_only += 1;
                }
                if u > 0 && (d as f64) < 0.1 * (u as f64) {
                    ratio_lt_10pct += 1;
                }
                if p > 0 {
                    bytes_per_pkt.push((u + d) / p);
                }
                if u > 0 {
                    session_sizes_up.push(u);
                }
                let minute = s / 60_000;
                let me =
                    per_minute
                        .entry(minute)
                        .or_insert((0, std::collections::HashSet::new(), 0));
                me.0 += 1;
                me.1.insert(remote);
                me.2 += u;
            }
        }
    }

    let total_up: u64 = ips.values().map(|v| v.up).sum();
    let total_down: u64 = ips.values().map(|v| v.down).sum();
    println!(
        "rows_scanned={rows_scanned} sessions={sessions_total} dest_ips={} up={total_up} down={total_down}",
        ips.len()
    );
    let mut list: Vec<(std::net::IpAddr, &IpAgg)> = ips.iter().map(|(k, v)| (*k, v)).collect();
    list.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.up));
    println!("\n== by (direction, protocol): up, down, sessions");
    for ((dir, proto), (u, d, n)) in &by_dir {
        println!("  dir={dir} proto={proto:>2} up={u:>12} down={d:>12} sessions={n}");
    }
    println!("\n== top 20 destinations by upload");
    for (ip, v) in list.iter().take(20) {
        println!(
            "{ip:16} up={:>10} down={:>9} pkts={:>7} flows={:>5} up_share={:>5.2}% span_h={:.2}",
            v.up,
            v.down,
            v.pkts,
            v.flows,
            100.0 * v.up as f64 / total_up as f64,
            (v.last - v.first) as f64 / 3_600_000.0
        );
    }
    let mut ups: Vec<u64> = ips.values().map(|v| v.up).collect();
    ups.sort_unstable();
    println!("\n== upload per destination quantiles (bytes)");
    for p in [0.5, 0.75, 0.9, 0.95, 0.99, 1.0] {
        println!("  p{:.0} = {}", p * 100.0, pct(&ups, p));
    }
    println!(
        "  sum={total_up} top20={} top20_share={:.1}%",
        list.iter().take(20).map(|(_, v)| v.up).sum::<u64>(),
        100.0 * list.iter().take(20).map(|(_, v)| v.up).sum::<u64>() as f64 / total_up as f64
    );

    println!("\n== remote_port distribution (top 20 by flows)");
    let mut ports: Vec<(&(u8, u16), &(u64, u64))> = proto_port.iter().collect();
    ports.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.0));
    for ((proto, port), (flows, up)) in ports.iter().take(20) {
        println!("  proto={proto:>2} port={port:>5} flows={flows:>8} up={up:>12}");
    }
    println!("  distinct (proto,port) pairs = {}", proto_port.len());
    let mut client_port_list: Vec<(&u16, &u64)> = client_ports.iter().collect();
    client_port_list.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(**v));
    println!(
        "  distinct client ports = {}; top: {:?}",
        client_ports.len(),
        client_port_list.iter().take(8).collect::<Vec<_>>()
    );

    durations.sort_unstable();
    ended_durations.sort_unstable();
    println!("\n== session duration (started..last_seen) ms");
    for p in [0.5, 0.9, 0.99, 1.0] {
        println!("  p{:.0} = {}", p * 100.0, pct(&durations, p));
    }
    println!(
        "  mean = {:.1}",
        durations.iter().map(|d| *d as f64).sum::<f64>() / durations.len() as f64
    );
    println!(
        "  ended sessions = {sessions_ended} ({}%), p50 ended = {}, p90 = {}",
        100 * sessions_ended / sessions_total.max(1),
        pct(&ended_durations, 0.5),
        pct(&ended_durations, 0.9)
    );
    println!(
        "  upload-only sessions = {up_only} ({:.1}%), down/up<10% = {ratio_lt_10pct} ({:.1}%)",
        100.0 * up_only as f64 / sessions_total as f64,
        100.0 * ratio_lt_10pct as f64 / sessions_total as f64
    );
    bytes_per_pkt.sort_unstable();
    session_sizes_up.sort_unstable();
    println!("\n== packet size (bytes/packet per session)");
    for p in [0.5, 0.9, 0.99] {
        println!("  p{:.0} = {}", p * 100.0, pct(&bytes_per_pkt, p));
    }
    println!("\n== per-session upload bytes");
    for p in [0.5, 0.9, 0.99] {
        println!("  p{:.0} = {}", p * 100.0, pct(&session_sizes_up, p));
    }
    println!("\n== concurrency (per minute)");
    let mut minute_list: Vec<(
        &i64,
        &(u64, std::collections::HashSet<std::net::IpAddr>, u64),
    )> = per_minute.iter().collect();
    minute_list.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.1.len()));
    println!(
        "  minutes_with_activity={} peak_distinct_ips={} peak_sessions={} peak_up={}",
        per_minute.len(),
        minute_list[0].1.1.len(),
        minute_list.iter().map(|(_, v)| v.0).max().unwrap_or(0),
        minute_list.iter().map(|(_, v)| v.2).max().unwrap_or(0)
    );
    let mut by_sessions = minute_list.clone();
    by_sessions.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.0));
    println!("  top minute by sessions: {:?}", by_sessions[0].1.0);
    let avg_ips = minute_list
        .iter()
        .map(|(_, v)| v.1.len() as f64)
        .sum::<f64>()
        / minute_list.len().max(1) as f64;
    println!("  avg distinct ips/minute = {avg_ips:.1}");

    println!("\n== remote_port by upload bytes (top 20)");
    let mut by_port: Vec<(
        &u16,
        &(u64, u64, std::collections::HashSet<std::net::IpAddr>),
    )> = port_up.iter().collect();
    by_port.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(v.0));
    for (port, (up, flows, peers)) in by_port.iter().take(20) {
        println!(
            "  port={port:>5} up={up:>12} share={:>5.2}% sessions={flows:>6} distinct_ips={}",
            *up as f64 / total_up as f64 * 100.0,
            peers.len()
        );
    }

    println!("\n== top 5 destinations: ports, durations");
    for (ip, v) in list.iter().take(5) {
        let ports = ip_ports.get(ip).cloned().unwrap_or_default();
        let mut pv: Vec<_> = ports.iter().map(|(k, vv)| (*k, *vv)).collect();
        pv.sort_unstable_by_key(|(_, vv)| std::cmp::Reverse(vv.0));
        println!(
            "  {ip:16} up={} down={} pkts={} sessions={} distinct_ports={} top_ports={:?}",
            v.up,
            v.down,
            v.pkts,
            v.flows,
            ports.len(),
            pv.iter().take(5).collect::<Vec<_>>()
        );
    }

    println!("\n== hourly upload and peer fan-out");
    for (hour, (up, sessions, peers)) in &hours {
        println!(
            "  {} up={:>12} sessions={:>6} distinct_ips={}",
            hour,
            up,
            sessions,
            peers.len()
        );
    }
    big_up_sizes.sort_unstable();
    println!(
        "\n== upload-only sessions >1MiB: n={} bytes/packet p50={} p90={} p99={}",
        big_up_sizes.len(),
        pct(&big_up_sizes, 0.5),
        pct(&big_up_sizes, 0.9),
        pct(&big_up_sizes, 0.99)
    );

    println!("\n== client_port fan-out (top 12 by sessions)");
    let mut cp_list: Vec<(&u16, &u64)> = client_ports.iter().collect();
    cp_list.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(**v));
    for (port, sessions) in cp_list.iter().take(12) {
        let (peers, up) = client_port_peers.get(port).cloned().unwrap_or_default();
        println!(
            "  client_port={port:>5} sessions={sessions:>6} distinct_peers={:>5} up={up}",
            peers.len()
        );
    }

    println!("\n== evidence samples");
    for (ip, _) in list.iter().take(3) {
        if let Some(samples) = examples.get(ip) {
            for (reason, ev, pc, oc) in samples {
                println!(
                    "  {ip}\n    reason={reason} proto_conf={pc} org_conf={oc}\n    evidence={}",
                    &ev.chars().take(400).collect::<String>()
                );
            }
        }
    }
    println!("\n== reason histogram (top 10)");
    let mut reasons: HashMap<String, u64> = HashMap::new();
    for samples in examples.values() {
        for (reason, _, _, _) in samples {
            *reasons.entry(reason.clone()).or_default() += 1;
        }
    }
    let mut rv: Vec<_> = reasons.into_iter().collect();
    rv.sort_unstable_by_key(|(_, v)| std::cmp::Reverse(*v));
    for (reason, count) in rv.iter().take(10) {
        println!("  {count:>4}  {reason}");
    }

    if let Some(out) = args.get(5) {
        let mut s = String::new();
        for (ip, v) in &list {
            s.push_str(&format!(
                "{ip},{},{},{},{}\n",
                v.up, v.down, v.pkts, v.flows
            ));
        }
        std::fs::write(out, s)?;
        println!("\nwrote {}", out);
    }
    Ok(())
}
