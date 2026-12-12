//! Throwaway forensic dump: aggregate one client's 24h traffic across dimensions.
//!
//! Usage: nqm_forensic <traffic-dir> <from-ms> <to-ms> [mac-substring]

use std::path::Path;
use std::time::Duration;

use netqmon_storage::engine::{DictionaryKind, TrafficEngine};
use netqmon_storage::query::{
    Dimension, FactKey, QueryEngine, QueryLimits, QueryPlan, RollupProjection, TimeWindow,
};

struct Row {
    key: FactKey,
    upload: u64,
    download: u64,
    packets: u64,
    flows: u64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let from_ms: i64 = args[2].parse()?;
    let to_ms: i64 = args[3].parse()?;
    let mac_needle = args.get(4).cloned();
    let scope_filter = args.get(5).map(|value| match value.as_str() {
        "internal" => netqmon_protocol::v1::FlowScope::Internal,
        "internet" => netqmon_protocol::v1::FlowScope::Internet,
        "tunnel" => netqmon_protocol::v1::FlowScope::Tunnel,
        "unknown" => netqmon_protocol::v1::FlowScope::Unknown,
        other => panic!("bad scope {other}"),
    });
    let only_dim = args.get(6).cloned();
    let dir_filter = match args.get(7).map(String::as_str) {
        Some("download") => Some(netqmon_protocol::v1::Direction::Download),
        Some("upload") => Some(netqmon_protocol::v1::Direction::Upload),
        _ => None,
    };

    let engine = TrafficEngine::open(dir)?;
    let limits = QueryLimits {
        memory_limit_bytes: 1 << 31,
        timeout: Duration::from_secs(900),
        scan_bytes: 1 << 40,
        scan_rows: 1 << 40,
        scan_parts: usize::MAX,
        hot_scan_rows: 4_000_000,
    };
    let query = QueryEngine::new(limits)?;
    let window = TimeWindow { from_ms, to_ms };

    let run = |dim: Dimension,
               projection: RollupProjection|
     -> Result<Vec<Row>, Box<dyn std::error::Error>> {
        let result = query.execute_rollup(
            &engine,
            QueryPlan {
                window,
                tier: None,
                dimension: dim,
                limit: 10_000,
                offset: 0,
            },
            projection,
        )?;
        Ok(result
            .rows
            .into_iter()
            .map(|row| Row {
                key: row.traffic.key,
                upload: row.traffic.upload_bytes,
                download: row.traffic.download_bytes,
                packets: row.traffic.packets,
                flows: row.traffic.flow_count,
            })
            .collect())
    };

    // Device rollup: find the client.
    let devices = run(Dimension::Device, RollupProjection::default())?;
    println!("== devices (24h, all scope)");
    let mut target = None;
    for row in &devices {
        let FactKey::Device(id) = row.key else {
            continue;
        };
        let name = engine
            .resolve(DictionaryKind::Device, id.0)
            .unwrap_or("<unknown>");
        if mac_needle
            .as_deref()
            .is_some_and(|needle| name.contains(needle))
        {
            target = Some(id);
        }
        println!(
            "{name:70} up={:>12} down={:>12} pkts={:>12} sessions={}",
            row.upload, row.download, row.packets, row.flows
        );
    }
    let Some(device) = target else {
        println!("target device not found");
        return Ok(());
    };
    println!("\n== target device {device:?}");

    let total = |rows: &[Row]| {
        rows.iter().fold((0u64, 0u64, 0u64), |acc, row| {
            (
                acc.0 + row.upload,
                acc.1 + row.download,
                acc.2 + row.packets,
            )
        })
    };

    let dims = [
        Dimension::Scope,
        Dimension::Direction,
        Dimension::TransportProtocol,
        Dimension::IpVersion,
        Dimension::Application,
        Dimension::Protocol,
        Dimension::Category,
        Dimension::Organization,
        Dimension::Domain,
        Dimension::Destination,
    ];
    for dim in dims {
        if let Some(ref only) = only_dim {
            if format!("{dim:?}").to_lowercase() != only.to_lowercase() {
                continue;
            }
        }
        let rows = run(
            dim,
            RollupProjection {
                device_id: Some(device),
                scope: scope_filter,
                direction: dir_filter,
                ..RollupProjection::default()
            },
        )?;
        let (up, down, pkts) = total(&rows);
        println!(
            "\n== {dim:?}  groups={} up={up} down={down} pkts={pkts}",
            rows.len()
        );
        let mut sorted = rows;
        sorted.sort_unstable_by_key(|row| std::cmp::Reverse(row.upload + row.download));
        for row in sorted.iter().take(4000) {
            let label = match row.key {
                FactKey::Scope(scope) => format!("scope:{scope:?}"),
                FactKey::Direction(direction) => format!("dir:{direction:?}"),
                FactKey::TransportProtocol(proto) => format!("l4:{proto}"),
                FactKey::IpVersion(version) => format!("ip:{version:?}"),
                FactKey::Application(id) => format!(
                    "app:{}",
                    engine
                        .resolve(DictionaryKind::Application, id.0)
                        .unwrap_or("?")
                ),
                FactKey::Protocol(id) => format!(
                    "l7:{}",
                    engine
                        .resolve(DictionaryKind::Protocol, id.0)
                        .unwrap_or("?")
                ),
                FactKey::Category(id) => format!(
                    "cat:{}",
                    engine
                        .resolve(DictionaryKind::Category, id.0)
                        .unwrap_or("?")
                ),
                FactKey::Organization(id) => format!(
                    "org:{}",
                    engine
                        .resolve(DictionaryKind::Organization, id.0)
                        .unwrap_or("?")
                ),
                FactKey::Domain(id) => format!(
                    "domain:{}",
                    engine.resolve(DictionaryKind::Domain, id.0).unwrap_or("?")
                ),
                FactKey::Destination(id) => format!(
                    "dst:{}",
                    engine
                        .resolve(DictionaryKind::RemoteIp, id.0)
                        .unwrap_or("?")
                ),
                other => format!("{other:?}"),
            };
            println!(
                "  {label:60} up={:>12} down={:>12} pkts={:>10} flows={}",
                row.upload, row.download, row.packets, row.flows
            );
        }
    }
    Ok(())
}
