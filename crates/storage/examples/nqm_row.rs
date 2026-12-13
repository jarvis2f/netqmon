//! Throwaway: dump every session row touching one remote IP.
//!
//! Usage: nqm_row <sessions-archive-dir> <remote-ip>

use std::fs::File;
use std::path::{Path, PathBuf};

use arrow_array::{Array, BinaryArray, Int64Array, UInt8Array, UInt16Array, UInt64Array};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let target: std::net::IpAddr = args[2].parse()?;
    let want: Vec<u8> = match target {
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
    let mut found = 0;
    let mut rows_total = 0u64;
    let mut files_read = 0u64;
    let mut sum_up = 0u64;
    let mut sum_down = 0u64;
    for path in &files {
        files_read += 1;
        let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)?.build()?;
        for batch in reader {
            let batch = batch?;
            rows_total += batch.num_rows() as u64;
            let g = |n: &str| batch.column_by_name(n).unwrap();
            let rip = g("remote_ip")
                .as_any()
                .downcast_ref::<BinaryArray>()
                .unwrap();
            let cip = g("client_ip")
                .as_any()
                .downcast_ref::<BinaryArray>()
                .unwrap();
            let d = g("direction")
                .as_any()
                .downcast_ref::<UInt8Array>()
                .unwrap();
            let s = g("started_at_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let l = g("last_seen_at_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let e = g("ended_at_ms")
                .as_any()
                .downcast_ref::<Int64Array>()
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
            let rv = g("revision")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let dc = g("dropped_contributions")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let te = g("traffic_event_count")
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            let sc = g("scope").as_any().downcast_ref::<UInt8Array>().unwrap();
            let cp = g("client_port")
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();
            let rp = g("remote_port")
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();
            for i in 0..batch.num_rows() {
                if rip.value(i) != want.as_slice() {
                    continue;
                }
                found += 1;
                sum_up += up.value(i);
                sum_down += down.value(i);
                println!(
                    "cport={} rport={} dir={} scope={} up={} down={} pkts={} started={} last={} ended={:?} rev={} events={} dropped={}",
                    cp.value(i),
                    rp.value(i),
                    d.value(i),
                    sc.value(i),
                    up.value(i),
                    down.value(i),
                    pk.value(i),
                    s.value(i),
                    l.value(i),
                    if e.is_valid(i) {
                        Some(e.value(i))
                    } else {
                        None
                    },
                    rv.value(i),
                    te.value(i),
                    dc.value(i)
                );
            }
        }
    }
    println!(
        "rows={found} sum_up={sum_up} sum_down={sum_down} files_read={files_read} rows_total={rows_total}"
    );
    Ok(())
}
