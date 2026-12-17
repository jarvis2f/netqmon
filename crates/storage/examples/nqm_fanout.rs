//! Throwaway: offline replay of a behavioural P2P-upload fingerprint over all clients.
//!
//! Usage: nqm_fanout <sessions-archive-dir> <from-ms> <to-ms>

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};

use arrow_array::{BinaryArray, Int64Array, UInt8Array, UInt16Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

#[derive(Default)]
struct Group {
    peers: HashSet<[u8; 16]>,
    up: u64,
    down: u64,
    pkts: u64,
    sessions: u64,
    first: i64,
    last: i64,
}

fn ip_key(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    if bytes.len() == 4 {
        out[10] = bytes[0];
        out[11] = bytes[1];
        out[12] = bytes[2];
        out[13] = bytes[3];
        out[14] = 0xff;
        out[15] = 0xff;
    } else if bytes.len() == 16 {
        out.copy_from_slice(bytes);
    }
    out
}

fn show(key: &[u8; 16]) -> String {
    if key[14] == 0xff && key[15] == 0xff {
        format!("{}.{}.{}.{}", key[10], key[11], key[12], key[13])
    } else {
        format!(
            "{:02x}{:02x}:{:02x}{:02x}::{:02x}{:02x}",
            key[0], key[1], key[2], key[3], key[14], key[15]
        )
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let from: i64 = args[2].parse()?;
    let to: i64 = args[3].parse()?;

    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("spart-") && n.ends_with(".parquet"))
        })
        .collect();
    files.sort();

    let mut groups: HashMap<([u8; 16], u16), Group> = HashMap::new();
    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let mut parts = name.trim_end_matches(".parquet").split('-');
        let _ = parts.next();
        let _ = parts.next();
        let window_start: i64 = parts.next().unwrap().parse().unwrap_or(0);
        if window_start + 7_200_000 < from || window_start > to {
            continue;
        }
        let file = File::open(path)?;
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)?.build()?;
        for batch in reader {
            let batch = batch?;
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
            let last = batch
                .column_by_name("last_seen_at_ms")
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
            let pkts = batch
                .column_by_name("packets")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            for i in 0..batch.num_rows() {
                if proto.value(i) != 17 {
                    continue;
                }
                let s = started.value(i);
                let l = last.value(i);
                if s >= to || l < from {
                    continue;
                }
                let key = (ip_key(cip.value(i)), cport.value(i));
                let g = groups.entry(key).or_default();
                g.peers.insert(ip_key(rip.value(i)));
                g.up += up.value(i);
                g.down += down.value(i);
                g.pkts += pkts.value(i);
                g.sessions += 1;
                g.first = if g.first == 0 { s } else { g.first.min(s) };
                g.last = g.last.max(l);
                let _ = rport;
            }
        }
    }

    let mut list: Vec<_> = groups.into_iter().collect();
    list.sort_unstable_by_key(|(_, g)| std::cmp::Reverse(g.peers.len()));
    println!("udp (client_ip,client_port) groups = {}", list.len());
    println!("\n== top 15 by distinct peers");
    for ((ip, port), g) in list.iter().take(15) {
        let total = g.up + g.down;
        println!(
            "  {}:{:<5} peers={:>5} sessions={:>6} up={:>11} down={:>10} up_ratio={:>5.3} avg_pkt={:>5}",
            show(ip),
            port,
            g.peers.len(),
            g.sessions,
            g.up,
            g.down,
            g.up as f64 / total.max(1) as f64,
            total / g.pkts.max(1)
        );
    }
    println!("\n== peer-set overlap among top groups");
    let top: Vec<_> = list.iter().take(6).collect();
    for i in 0..top.len() {
        for j in (i + 1)..top.len() {
            let a = &top[i].1.peers;
            let b = &top[j].1.peers;
            let inter = a.intersection(b).count();
            let uni = a.union(b).count();
            println!(
                "  {}:{} vs {}:{} shared={} jaccard={:.3}",
                show(&top[i].0.0),
                top[i].0.1,
                show(&top[j].0.0),
                top[j].0.1,
                inter,
                inter as f64 / uni.max(1) as f64
            );
        }
    }

    println!("\n== threshold replay (per client socket, 24h)");
    for (min_peers, min_up_mb, min_ratio) in [
        (20u64, 10u64, 0.90f64),
        (50, 50, 0.90),
        (100, 100, 0.95),
        (50, 20, 0.95),
    ] {
        let matched: Vec<_> = list
            .iter()
            .filter(|(_, g)| {
                let total = g.up + g.down;
                g.peers.len() as u64 >= min_peers
                    && g.up >= min_up_mb * 1024 * 1024
                    && g.up as f64 / total.max(1) as f64 >= min_ratio
            })
            .collect();
        println!(
            "  peers>={min_peers} up>={min_up_mb}MiB ratio>={min_ratio}: {} groups",
            matched.len()
        );
        for ((ip, port), g) in matched.iter().take(6) {
            println!(
                "     {}:{port} peers={} up={}",
                show(ip),
                g.peers.len(),
                g.up
            );
        }
    }
    Ok(())
}
