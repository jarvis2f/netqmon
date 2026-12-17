//! Throwaway: inspect contribution-archive rows for one device/direction and
//! check whether the referenced sessions exist in the session archive.
//!
//! Usage: nqm_contrib <traffic-dir> <from-ms> <to-ms> <device-id|0> <direction 1|2|0>

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};

use arrow_array::{Array, Int64Array, StringArray, UInt8Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

#[derive(Default)]
struct Agg {
    up: u64,
    down: u64,
    pkts: u64,
    rows: u64,
    first: i64,
    last: i64,
}

fn files(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|it| {
            it.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".parquet"))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let root = Path::new(&args[1]);
    let from: i64 = args[2].parse()?;
    let to: i64 = args[3].parse()?;
    let device: u64 = args[4].parse()?;
    let direction: u8 = args[5].parse()?;

    let mut by_session: HashMap<String, Agg> = HashMap::new();
    let mut by_device_dir: BTreeMap<(u64, u8), Agg> = BTreeMap::new();
    let mut rows_total = 0u64;
    for path in files(&root.join("contrib-archive"), "cpart-") {
        let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&path)?)?.build()?;
        for batch in reader {
            let batch = batch?;
            let g = |n: &str| batch.column_by_name(n).unwrap();
            let minute = g("minute_start_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let sid = g("session_id")
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let dev = g("device_id")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let dir = g("direction")
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let up = g("upload_bytes")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let down = g("download_bytes")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let pk = g("packets").as_any().downcast_ref::<UInt64Array>().unwrap();
            let ev_min = g("min_event_at_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let ev_max = g("max_event_at_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            for i in 0..batch.num_rows() {
                let m = minute.value(i);
                if m < from || m >= to {
                    continue;
                }
                rows_total += 1;
                let d = dir.value(i);
                let dev_id = dev.value(i);
                let e = by_device_dir.entry((dev_id, d)).or_default();
                e.up += up.value(i);
                e.down += down.value(i);
                e.pkts += pk.value(i);
                e.rows += 1;
                e.first = if e.first == 0 {
                    ev_min.value(i)
                } else {
                    e.first.min(ev_min.value(i))
                };
                e.last = e.last.max(ev_max.value(i));
                if dev_id == device && (direction == 0 || d == direction) {
                    let a = by_session.entry(sid.value(i).to_owned()).or_default();
                    a.up += up.value(i);
                    a.down += down.value(i);
                    a.pkts += pk.value(i);
                    a.rows += 1;
                    a.first = if a.first == 0 {
                        ev_min.value(i)
                    } else {
                        a.first.min(ev_min.value(i))
                    };
                    a.last = a.last.max(ev_max.value(i));
                }
            }
        }
    }
    println!("contrib rows in window = {rows_total}");
    println!("\n== totals by (device_id, direction): up, down, rows");
    for ((dev_id, d), a) in &by_device_dir {
        println!(
            "  dev={dev_id:<3} dir={d} up={:>12} down={:>12} rows={:>6}",
            a.up, a.down, a.rows
        );
    }

    let mut sessions: Vec<_> = by_session.into_iter().collect();
    sessions.sort_unstable_by_key(|(_, a)| std::cmp::Reverse(a.up + a.down));
    println!("\n== top sessions for dev={device} dir={direction} (by bytes)");
    for (sid, a) in sessions.iter().take(12) {
        println!(
            "  up={:>12} down={:>12} rows={:>4} span={}..{}  {}",
            a.up, a.down, a.rows, a.first, a.last, sid
        );
    }

    // Check which of these sessions exist in the session archive.
    let wanted: std::collections::HashSet<&str> = sessions
        .iter()
        .take(200)
        .map(|(sid, _)| sid.as_str())
        .collect();
    let mut found: std::collections::HashMap<String, (u64, u8, u64, u64)> = HashMap::new();
    for path in files(&root.join("sessions-archive"), "spart-") {
        let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&path)?)?.build()?;
        for batch in reader {
            let batch = batch?;
            let g = |n: &str| batch.column_by_name(n).unwrap();
            let sid = g("session_id")
                .as_any()
                .downcast_ref::<StringArray>()
                .unwrap();
            let dev = g("device_id")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let dir = g("direction")
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let up = g("upload_bytes")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let down = g("download_bytes")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            for i in 0..batch.num_rows() {
                let id = sid.value(i);
                if wanted.contains(id) {
                    found.insert(
                        id.to_owned(),
                        (dev.value(i), dir.value(i), up.value(i), down.value(i)),
                    );
                }
            }
        }
    }
    let missing: Vec<&str> = wanted
        .iter()
        .filter(|sid| !found.contains_key(**sid))
        .copied()
        .collect();
    let mut missing_bytes = 0u64;
    for (sid, a) in sessions.iter().take(200) {
        if !found.contains_key(sid) {
            missing_bytes += a.up + a.down;
        }
    }
    let mut found_bytes = 0u64;
    for (sid, a) in sessions.iter().take(200) {
        if found.contains_key(sid) {
            found_bytes += a.up + a.down;
        }
    }
    println!(
        "\n== session lookup for top {} sessions: found={} missing={} found_bytes={} missing_bytes={}",
        wanted.len(),
        found.len(),
        missing.len(),
        found_bytes,
        missing_bytes
    );
    for (sid, (dev, d, up, down)) in found.iter().take(8) {
        println!("  FOUND dev={dev} dir={d} up={up} down={down}  {sid}");
    }
    for sid in missing.iter().take(8) {
        println!("  MISSING {sid}");
    }
    Ok(())
}
